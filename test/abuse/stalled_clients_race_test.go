//go:build race

package abuse

// The race detector makes TLS and SQLite many times slower. The full number
// would then test the speed of the machine.
const stalledClients = 50
