// Package driver collects typed observations from one managed device and
// management context. Use New with a Reader or Replay, Wrap to borrow an
// existing GoSNMP session, or Dial to own a connection. Discover enables
// class-specific views. Check both Sample.Completion and Field.State before
// using a result to replace a previous observation.
package driver
