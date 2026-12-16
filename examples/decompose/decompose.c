#include <stdint.h>
#define Q 8380417
#define GAMMA2 ((Q-1)/32)

/* Dilithium reference rounding.c (GAMMA2 = (Q-1)/32): a = a1*2*GAMMA2 + a0 with
   -GAMMA2 < a0 <= GAMMA2, except a1 = (Q-1)/(2*GAMMA2) is mapped to a1 = 0, a0 = a0 - 1. */
int32_t decompose(int32_t *a0, int32_t a) {
  int32_t a1;
  a1  = (a + 127) >> 7;
  a1  = (a1*1025 + (1 << 21)) >> 22;
  a1 &= 15;
  *a0  = a - a1*2*GAMMA2;
  *a0 -= (((Q-1)/2 - *a0) >> 31) & Q;
  return a1;
}
