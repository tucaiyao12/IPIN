#include "ed25519.h"
#include "sha512.h"
#include "ge.h"
#include "sc.h"

static int consttime_equal(const unsigned char *x, const unsigned char *y) {
    unsigned char r = 0;

    r = x[0] ^ y[0];
    #define F(i) r |= x[i] ^ y[i]
    F(1);
    F(2);
    F(3);
    F(4);
    F(5);
    F(6);
    F(7);
    F(8);
    F(9);
    F(10);
    F(11);
    F(12);
    F(13);
    F(14);
    F(15);
    F(16);
    F(17);
    F(18);
    F(19);
    F(20);
    F(21);
    F(22);
    F(23);
    F(24);
    F(25);
    F(26);
    F(27);
    F(28);
    F(29);
    F(30);
    F(31);
    #undef F

    return !r;
}

int ed25519_verify(const unsigned char *signature, const unsigned char *message, size_t message_len, const unsigned char *public_key) {
    unsigned char h[64];
    unsigned char checker[32];
    sha512_context hash;
    ge_p3 A;
    ge_p2 R;

    if (signature[63] & 224) {
        return 0;
    }

    /* S must be < L (group order), else S+L is a malleated second
       valid signature for the same message (audit 2026-12-26).
       L little-endian: 2^252 + 27742317777372353535851937790883648493. */
    {
        static const unsigned char L[32] = {
            0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,
            0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
            0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10
        };
        int i, lt = 0, gt = 0;
        for (i = 31; i >= 0; i--) {
            if (!lt && !gt) {
                if (signature[32+i] < L[i]) lt = 1;
                else if (signature[32+i] > L[i]) gt = 1;
            }
        }
        if (!lt) return 0; /* S >= L */
    }

    if (ge_frombytes_negate_vartime(&A, public_key) != 0) {
        return 0;
    }

    /* Reject small-order public keys: [8]A == identity means A is in
       the small subgroup, and signatures for such an "identity" are
       forgeable by anyone (audit 2026-12-26: identity-point pubkey
       verified a hand-made signature). Honest keys are prime-order,
       so this never rejects a real identity. A here is negated,
       which has the same order. */
    {
        ge_p2 p; ge_p1p1 t; unsigned char enc[32]; int i, is_id;
        ge_p3_to_p2(&p, &A);
        for (i = 0; i < 3; i++) {
            ge_p2_dbl(&t, &p);
            ge_p1p1_to_p2(&p, &t);
        }
        ge_tobytes(enc, &p);
        is_id = (enc[0] == 1);
        for (i = 1; i < 32; i++) is_id &= (enc[i] == 0);
        if (is_id) return 0;
    }

    sha512_init(&hash);
    sha512_update(&hash, signature, 32);
    sha512_update(&hash, public_key, 32);
    sha512_update(&hash, message, message_len);
    sha512_final(&hash, h);
    
    sc_reduce(h);
    ge_double_scalarmult_vartime(&R, h, &A, signature + 32);
    ge_tobytes(checker, &R);

    if (!consttime_equal(checker, signature)) {
        return 0;
    }

    return 1;
}
