// Package sandbox applies Landlock filesystem constraints to the calling
// process, so a capability server narrows its own visible paths at startup.
//
// Invariant: an applied Landlock ruleset cannot be revoked, so the rule set
// must be complete in one call.
//
// See docs/sandbox.md for the capability-author guide.
package sandbox
