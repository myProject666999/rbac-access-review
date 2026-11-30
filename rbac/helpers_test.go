package rbac

import "time"

// timeoutChan is the per-test watchdog used to prove aggregation terminates
// even in the presence of cycles.
func timeoutChan() <-chan time.Time { return time.After(5 * time.Second) }
