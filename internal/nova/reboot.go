package nova

import "strings"

// isHardReboot reports whether a reboot action's body asks for a hard reboot. ServerAction has
// checked the body against upstream's schema (schemas/servers.py reboot): an object whose only
// property is type, one of HARD, Hard, hard, SOFT, Soft or soft.
func isHardReboot(body any) bool {
	obj, _ := body.(map[string]any)
	rebootType, _ := obj["type"].(string)
	return strings.EqualFold(rebootType, "HARD")
}
