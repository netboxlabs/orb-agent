package secretsmgr

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.yaml.in/yaml/v4"
)

func TestNewAuthentication(t *testing.T) {
	tests := []struct {
		name      string
		method    string
		args      map[string]any
		expectErr bool
	}{
		{
			name:      "token auth with valid args",
			method:    "token",
			args:      map[string]any{"token": "test-token"},
			expectErr: false,
		},
		{
			name:      "token auth without token",
			method:    "token",
			args:      map[string]any{},
			expectErr: true,
		},
		{
			name:      "unsupported auth method",
			method:    "unsupported",
			args:      map[string]any{},
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, err := newAuthentication(tt.method, tt.args)

			if tt.expectErr {
				assert.Error(t, err)
				assert.Nil(t, auth)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, auth)
			}
		})
	}
}

// TestNewAuthentication_AMissingFieldIsNamed leaves out a field each auth
// method requires: the error names it, rather than a type error no value
// explains.
func TestNewAuthentication_AMissingFieldIsNamed(t *testing.T) {
	for _, tc := range []struct {
		method, field string
		args          map[string]any
	}{
		{"token", "token", map[string]any{}},
		{"approle", "role_id", map[string]any{"secret_id": "s"}},
		{"userpass", "password", map[string]any{"username": "u"}},
		{"kubernetes", "role", map[string]any{}},
		{"ldap", "username", map[string]any{"password": "p"}},
	} {
		t.Run(tc.method, func(t *testing.T) {
			_, err := newAuthentication(tc.method, tc.args)
			assert.EqualError(t, err, "failed to unmarshal '"+tc.method+"' auth_args: missing required field '"+tc.field+"'")
		})
	}
}

// TestNewAuthentication_AMistypedValueIsNamedNotQuoted gives a Vault login a
// value of the wrong type, as a string for AppRole's wrapping_token. go-yaml's
// type error quotes the value, whole when it has 10 characters or less, and
// it can be a credential put in the wrong field: the error names the field
// and the type it takes instead.
func TestNewAuthentication_AMistypedValueIsNamedNotQuoted(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   map[string]any
		quoted []string
		named  []string
	}{{
		name:   "a short string for a bool",
		args:   map[string]any{"wrapping_token": "cnrye55d"},
		quoted: []string{"cnrye55d"},
		named:  []string{"auth_args.wrapping_token: expected a bool"},
	}, {
		name:   "a long string for a bool",
		args:   map[string]any{"wrapping_token": "hvs.CAESIcanarylong0123456789abcdef0123456789abcdef"},
		quoted: []string{"hvs.CAE"},
		named:  []string{"auth_args.wrapping_token: expected a bool"},
	}, {
		name:   "a number for a bool",
		args:   map[string]any{"wrapping_token": 31415926},
		quoted: []string{"31415926"},
		named:  []string{"auth_args.wrapping_token: expected a bool"},
	}, {
		name:   "a list for a string",
		args:   map[string]any{"mount_path": []any{"cnrmlist"}},
		quoted: []string{"cnrmlist"},
		named:  []string{"auth_args.mount_path: expected a string"},
	}, {
		name:   "two fields",
		args:   map[string]any{"wrapping_token": "cnrye55d", "mount_path": map[string]any{"k": "cnrmmap"}},
		quoted: []string{"cnrye55d", "cnrmmap"},
		named:  []string{"auth_args.wrapping_token: expected a bool", "auth_args.mount_path: expected a string"},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{"role_id": "r", "secret_id": "s"}
			for k, v := range tc.args {
				args[k] = v
			}
			auth, err := newAuthentication("approle", args)
			assert.Nil(t, auth)
			if !assert.Error(t, err) {
				return
			}
			for _, value := range tc.quoted {
				assert.NotContains(t, err.Error(), value, "the error quotes no value")
			}
			for _, field := range tc.named {
				assert.Contains(t, err.Error(), field, "the error names the field and its type")
			}
		})
	}
}

// TestNewAuthentication_AMergeKeyInTheArgsIsAPlainKey pins that a "<<" key
// left in auth_args, as JSON or a quoted YAML key writes one, is a key like
// any other: the value under it is not merged into the login. The YAML
// encoder quotes such a key, so the decoder does not read it as a merge.
func TestNewAuthentication_AMergeKeyInTheArgsIsAPlainKey(t *testing.T) {
	auth, err := newAuthentication("approle", map[string]any{
		"role_id": "r", "secret_id": "s",
		"<<": map[string]any{"wrapping_token": "mrgS3cr3t"},
	})
	assert.NoError(t, err)
	assert.Equal(t, &AuthAppRole{RoleID: "r", SecretID: "s"}, auth)
}

// TestMistypedArgs_ATypeErrorNoFieldExplainsQuotesNoValue pins the message
// for a type error that no single auth_args value explains: it quotes no
// value.
func TestMistypedArgs_ATypeErrorNoFieldExplainsQuotesNoValue(t *testing.T) {
	assert.Equal(t, "a value has the wrong type",
		mistypedArgs(&AuthAppRole{}, map[string]any{"role_id": "r", "secret_id": "s"}))
}

func TestTokenAuth_Authenticate(t *testing.T) {
	// Use shared test vault server
	// If setup failed (e.g., Docker port binding), createTestVault will skip via getTestVaultClient
	_, client := createTestVault(t)

	ctx := context.Background()

	// Test with invalid token
	auth := &AuthToken{Token: "invalid-token"}
	client.SetToken("invalid-token")

	// This should fail
	secret, err := auth.vaultAuthenticate(ctx, client)
	assert.Error(t, err)
	assert.Nil(t, secret)
}

func TestAuthAppRole_YAMLOmitEmpty(t *testing.T) {
	tests := []struct {
		name         string
		authAppRole  AuthAppRole
		expectedYAML string
		description  string
	}{
		{
			name: "with all fields",
			authAppRole: AuthAppRole{
				RoleID:        "test-role-id",
				SecretID:      "test-secret-id",
				WrappingToken: true,
				MountPath:     stringPtr("custom-path"),
			},
			expectedYAML: `role_id: test-role-id
secret_id: test-secret-id
wrapping_token: true
mount_path: custom-path
`,
			description: "All fields should be present in YAML",
		},
		{
			name: "omit empty fields",
			authAppRole: AuthAppRole{
				RoleID:        "test-role-id",
				SecretID:      "test-secret-id",
				WrappingToken: false, // zero value should be omitted
				MountPath:     nil,   // nil pointer should be omitted
			},
			expectedYAML: `role_id: test-role-id
secret_id: test-secret-id
`,
			description: "Zero values should be omitted from YAML due to omitempty tag",
		},
		{
			name: "omit empty mount_path only",
			authAppRole: AuthAppRole{
				RoleID:        "test-role-id",
				SecretID:      "test-secret-id",
				WrappingToken: true,
				MountPath:     nil, // nil pointer should be omitted
			},
			expectedYAML: `role_id: test-role-id
secret_id: test-secret-id
wrapping_token: true
`,
			description: "Only nil mount_path should be omitted",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test marshaling (struct -> YAML)
			yamlBytes, err := yaml.Marshal(tt.authAppRole)
			assert.NoError(t, err, "Failed to marshal AuthAppRole to YAML")
			assert.Equal(t, tt.expectedYAML, string(yamlBytes), tt.description)

			// Test unmarshaling (YAML -> struct)
			var unmarshaled AuthAppRole
			err = yaml.Unmarshal([]byte(tt.expectedYAML), &unmarshaled)
			assert.NoError(t, err, "Failed to unmarshal YAML to AuthAppRole")

			// Compare the unmarshaled struct with expected values
			assert.Equal(t, tt.authAppRole.RoleID, unmarshaled.RoleID, "RoleID should match")
			assert.Equal(t, tt.authAppRole.SecretID, unmarshaled.SecretID, "SecretID should match")
			assert.Equal(t, tt.authAppRole.WrappingToken, unmarshaled.WrappingToken, "WrappingToken should match")

			if tt.authAppRole.MountPath == nil {
				assert.Nil(t, unmarshaled.MountPath, "MountPath should be nil")
			} else {
				assert.NotNil(t, unmarshaled.MountPath, "MountPath should not be nil")
				assert.Equal(t, *tt.authAppRole.MountPath, *unmarshaled.MountPath, "MountPath values should match")
			}
		})
	}
}

func TestAuthAppRole_YAMLValidation(t *testing.T) {
	tests := []struct {
		name      string
		yamlData  string
		expectErr bool
		errMsg    string
	}{
		{
			name: "valid minimal config",
			yamlData: `role_id: test-role-id
secret_id: test-secret-id
`,
			expectErr: false,
		},
		{
			name: "missing role_id",
			yamlData: `secret_id: test-secret-id
`,
			expectErr: true,
			errMsg:    "missing required field 'role_id'",
		},
		{
			name: "missing secret_id",
			yamlData: `role_id: test-role-id
`,
			expectErr: true,
			errMsg:    "missing required field 'secret_id'",
		},
		{
			name: "valid with optional fields",
			yamlData: `role_id: test-role-id
secret_id: test-secret-id
wrapping_token: true
mount_path: custom-mount
`,
			expectErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var authAppRole AuthAppRole
			err := yaml.Unmarshal([]byte(tt.yamlData), &authAppRole)

			if tt.expectErr {
				assert.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
				assert.NotEmpty(t, authAppRole.RoleID)
				assert.NotEmpty(t, authAppRole.SecretID)
			}
		})
	}
}

// Helper function to create a string pointer
func stringPtr(s string) *string {
	return &s
}
