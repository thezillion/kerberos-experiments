package kcm

// Toy KCM binary protocol over Unix domain socket.
//
// Frame: u8 opcode | u16 name_len | name | u32 data_len | data
//
// Opcodes:
//   1 GET    — fetch cache bytes for uid+name
//   2 PUT    — store cache bytes
//   3 LIST   — list cache names for uid (data empty)
//   4 DESTROY — remove cache
//   5 RESOLVE — return default cache name for uid

const (
	OpGet = 1
	OpPut = 2
	OpList = 3
	OpDestroy = 4
	OpResolve = 5
)
