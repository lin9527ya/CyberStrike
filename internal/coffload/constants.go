package coffload

const (
	fileHeaderSize    = 20
	sectionHeaderSize = 40
	symbolSize        = 18
	relocSize         = 10
	machineAMD64      = 0x8664

	relAddr64   = 1
	relAddr32   = 2
	relAddr32NB = 3
	relRel32    = 4 // 4..9 are REL32 with 0..5 extra bytes
	relRel325   = 9
)
