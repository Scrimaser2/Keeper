package vault

import "sync/atomic"

// Test subprocesses install a hook to terminate at named durability boundaries.
// The nil default keeps production behavior unchanged.
var faultInjectionHook atomic.Pointer[func(string)]
var faultInjectionErrorHook atomic.Pointer[func(string) error]

func reachFaultInjectionPoint(name string) {
	if hook := faultInjectionHook.Load(); hook != nil {
		(*hook)(name)
	}
}

func injectFaultErrorPoint(name string) error {
	if hook := faultInjectionErrorHook.Load(); hook != nil {
		return (*hook)(name)
	}
	return nil
}
