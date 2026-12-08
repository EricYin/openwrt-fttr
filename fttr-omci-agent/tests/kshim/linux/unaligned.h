#include <linux/types.h>
/* Userspace shim. */
static inline u16 get_unaligned_be16(const u8 *p)
{ return (u16)((u16)p[0] << 8 | p[1]); }
static inline u32 get_unaligned_be32(const u8 *p)
{ return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }
static inline void put_unaligned_be16(u16 v, u8 *p)
{ p[0] = (u8)(v >> 8); p[1] = (u8)v; }
static inline void put_unaligned_be32(u32 v, u8 *p)
{ p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v; }
