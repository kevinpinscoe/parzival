//go:build darwin || linux

package human

import "fmt"

// Exit codes. Each failure before the command starts has its own. Once the
// command has started its own status is returned, or 128+N if signal N killed
// it, so a command that itself exits with one of these numbers cannot be told
// apart by the number alone; the message on stderr can.
//
// A signal before the command starts also ends the run with 128+N.
const (
	ExUsage        = 2   // the command line is wrong
	ExEnv          = 101 // gate 0: a refused variable is set
	ExUser         = 102 // gate 1: not the pinned user
	ExHost         = 103 // gate 1: not the pinned host
	ExConfig       = 104 // gate 2: the trusted config is missing, untrusted or invalid
	ExTTY          = 105 // gate 3: no controlling terminal
	ExCommand      = 106 // gate 3: the command is unlisted or not trusted
	ExConfirm      = 107 // gate 3: the typed confirmation did not match
	ExOp           = 108 // the 1Password CLI is missing or not trusted
	ExAuth         = 109 // the 1Password sign-in failed or was cancelled
	ExSecretID     = 110 // the SecretID could not be read, or is malformed
	ExSignout      = 111 // the 1Password sign-out was not confirmed
	ExLogin        = 112 // the AppRole login failed
	ExFetch        = 113 // a secret could not be fetched
	ExRevoke       = 114 // the token's revocation was not confirmed
	ExDeliver      = 115 // the credential could not be rendered or written
	ExChildChanged = 116 // the trusted command changed after the confirmation
	ExStart        = 117 // the command could not be started
	ExCleanup      = 118 // the RAM disk could not be detached
)

var exitNames = map[int]string{
	ExUsage:        "usage",
	ExEnv:          "environment",
	ExUser:         "user",
	ExHost:         "host",
	ExConfig:       "trusted-config",
	ExTTY:          "no-terminal",
	ExCommand:      "untrusted-command",
	ExConfirm:      "not-confirmed",
	ExOp:           "untrusted-op",
	ExAuth:         "1password-signin",
	ExSecretID:     "secret-id",
	ExSignout:      "1password-signout",
	ExLogin:        "approle-login",
	ExFetch:        "fetch",
	ExRevoke:       "revoke",
	ExDeliver:      "deliver",
	ExChildChanged: "command-changed",
	ExStart:        "start",
	ExCleanup:      "ram-disk-cleanup",
}

// exitName is the registry name of code, for the audit log.
func exitName(code int) string {
	if n, ok := exitNames[code]; ok {
		return n
	}
	return fmt.Sprintf("signal-%d", code-128)
}
