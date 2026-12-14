package policy

import (
	"context"
	"errors"
	"iter"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/mapping"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/neighbors"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

const (
	neighborWalkFailedMsg = "neighbor walk failed; the device is sent without cables"
	neighborReadFailedMsg = "neighbor data could not be read; the device is sent without cables"
)

// neighborRead is what a crawl hands to the cable step.
type neighborRead struct {
	data            neighbors.SNMPData
	lldpRead        bool
	numberIsIfIndex bool
	ifIndexByIface  map[*diode.Interface]int // interfaces as mapped
	ifIndexByIP     map[*diode.IPAddress]int // the interface each address entity is assigned to
}

// walkNeighbors walks the LLDP tables. ok is false when they could not be
// read whole. err is set only when the policy stopped.
func (r *Runner) walkNeighbors(ctx context.Context, log *slog.Logger, host *snmp.Host) (values mapping.ObjectIDValueMap, ok bool, err error) {
	// Half the time left, so a device slow to answer LLDP still leaves the
	// crawl time to send what it already read.
	walkCtx := ctx
	if deadline, has := ctx.Deadline(); has {
		var cancel context.CancelFunc
		walkCtx, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		defer cancel()
	}

	handoff := newWalkHandoff(log)
	startWalk(func() {
		defer sendWalkPanic(handoff)
		out, err := host.WalkComplete(walkCtx, neighbors.LLDPObjectIDs())
		handoff.deliver(walkResult{out, err})
	})

	var res walkResult
	select {
	case <-walkCtx.Done():
		handoff.abandon()
		res.err = context.Cause(walkCtx)
	case res = <-handoff.ch:
	}

	var walkPanic *panicError
	panicked := errors.As(res.err, &walkPanic)
	if panicked {
		log.Warn(neighborWalkFailedMsg, "error", walkPanic, "stack", string(walkPanic.stack))
	}
	if r.ctx.Err() != nil {
		return nil, false, context.Cause(r.ctx)
	}
	switch {
	case panicked:
		return nil, false, nil
	case res.err != nil:
		log.Warn(neighborWalkFailedMsg, "error", res.err)
		return nil, false, nil
	}
	return res.oids, true, nil
}

// readNeighbors builds what the cable step needs from the device's walk and,
// when walked, its LLDP tables. A panic here is a device without cables, not
// a failed crawl.
func (r *Runner) readNeighbors(log *slog.Logger, oids, lldp mapping.ObjectIDValueMap, walked bool, vendor string, entities []diode.Entity, ifIndexByIface map[*diode.Interface]int) (read *neighborRead) {
	defer func() {
		if recovered := recover(); recovered != nil {
			p := &panicError{value: recovered, stack: debug.Stack()}
			log.Warn(neighborReadFailedMsg, "error", p, "stack", string(p.stack))
			read = nil
		}
	}()

	sets := []mapping.ObjectIDValueMap{oids}
	if walked {
		sets = append(sets, lldp)
	}
	data := neighbors.ParseSNMP(oidValues(sets...))

	ifIndexByIP := map[*diode.IPAddress]int{}
	for _, e := range entities {
		addr, isAddr := e.(*diode.IPAddress)
		if !isAddr {
			continue
		}
		if iface, isIface := addr.AssignedObject.(*diode.Interface); isIface {
			if ifIndex, known := ifIndexByIface[iface]; known {
				ifIndexByIP[addr] = ifIndex
			}
		}
	}

	return &neighborRead{
		data:            data,
		lldpRead:        walked && data.LLDPAnswered(),
		numberIsIfIndex: vendor == "juniper",
		ifIndexByIface:  ifIndexByIface,
		ifIndexByIP:     ifIndexByIP,
	}
}

// oidValues yields the OID and value of every entry of sets, in order.
func oidValues(sets ...mapping.ObjectIDValueMap) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for _, set := range sets {
			for oid, v := range set {
				if !yield(oid, v.Value) {
					return
				}
			}
		}
	}
}
