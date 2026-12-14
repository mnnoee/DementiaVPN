// Package dtl implements the Dementia Transport Layer: a polymorphic
// obfuscation and traffic-shaping layer that sits between the WireGuard
// engine and the real UDP socket. The WireGuard cryptographic core is left
// untouched; DTL only wraps and unwraps datagrams.
package dtl
