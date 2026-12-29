// Package smtpserver implements RFC 5321 SMTP and RFC 2033 LMTP server
// protocol handling.
//
// The package is a nested module with its own version. Its exported API is
// stable: later v1 releases only add to it. It provides protocol framing, state
// management, TLS, capability advertisement, bounded CHUNKING storage, and exact
// SMTP/LMTP result handling. Storage and delivery policy remain the caller's
// responsibility.
package smtpserver
