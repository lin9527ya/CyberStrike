package coffload

// Resolver maps an external COFF symbol name to its runtime address.
type Resolver func(name string) (uintptr, bool)
