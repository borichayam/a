#include <stdio.h>
#include <cstring>

#define N 4
#define ROUND 10
#define BLOCK_SIZE 16


unsigned char state[16];
unsigned char key[16];
unsigned char round_key[ROUND + 1][16];
unsigned char rcon[10] = {
    0x01, 0x02, 0x04, 0x08, 0x10,
    0x20, 0x40, 0x80, 0x1B, 0x36
};

void print_state(unsigned char *state) {
    for(int i = 0; i < N; i++) {
        for(int j = 0; j < N; j++) {
            printf("%02X ", state[4 * j + i]);
        }
        printf("\n");
    }
}
void shift_rows(unsigned char *state) {
    unsigned char temp[16];

    memcpy(temp, state, 16);

    for(int r = 0; r < 4; r++) {
        for(int c = 0; c < 4; c++) {
            state[4*c + r] =
                temp[4*((c+r)%4) + r];
        }
    }
}
void inv_shift_rows(unsigned char *state) {
    unsigned char temp[16];

    memcpy(temp, state, 16);

    for(int r = 0; r < 4; r++) {
        for(int c = 0; c < 4; c++) {
            state[4*c + r] =
                temp[4*((c-r+4)%4) + r];
        }
    }
}
void sub_bytes(unsigned char *state) {
    for(int i = 0; i < 16; i++)
        state[i] = sbox[state[i]];
}
void inv_sub_bytes(unsigned char *state) {
    for(int i = 0; i < 16; i++)
        state[i] = inv_sbox[state[i]];
    // S-box가 256개 원소의 1차원 배열이라면 행과 열을 따로 계산할 필요 없음. 아래 한 줄이면 됨.
    state[i] = sbox[state[i]];
}

unsigned char doub(unsigned char a) {
    if(a & 0x80)
        return (a << 1) ^ 0x1B;
    else
        return a << 1;
}
void mix_columns(unsigned char *state) {
    unsigned char a[4];

    for(int i = 0; i < 16; i += 4) {
        memcpy(a, state + i, 4);

        state[i] = doub(a[0])
            ^ doub(a[1]) ^ a[1]
            ^ a[2] ^ a[3];

        state[i+1] = a[0]
            ^ doub(a[1])
            ^ doub(a[2]) ^ a[2]
            ^ a[3];

        state[i+2] = a[0] ^ a[1]
            ^ doub(a[2])
            ^ doub(a[3]) ^ a[3];

        state[i+3] = doub(a[0]) ^ a[0]
            ^ a[1] ^ a[2]
            ^ doub(a[3]);
    }
}
void inv_mix_columns(unsigned char *state) {
    unsigned char a[4];

    for(int i = 0; i < 16; i += 4) {
        memcpy(a, state + i, 4);

        state[i] = mul0e(a[0]) ^ mul0b(a[1])
                 ^ mul0d(a[2]) ^ mul09(a[3]);

        state[i+1] = mul09(a[0]) ^ mul0e(a[1])
                   ^ mul0b(a[2]) ^ mul0d(a[3]);

        state[i+2] = mul0d(a[0]) ^ mul09(a[1])
                   ^ mul0e(a[2]) ^ mul0b(a[3]);

        state[i+3] = mul0b(a[0]) ^ mul0d(a[1])
                   ^ mul09(a[2]) ^ mul0e(a[3]);
    }
}

void key_schedule(unsigned char *key,unsigned char round_key[ROUND+1][16]) {
    memcpy(round_key[0], key, 16);

    for(int i = 1; i <= ROUND; i++) {
        unsigned char temp[4];

        // RotWord
        temp[0] = round_key[i-1][13];
        temp[1] = round_key[i-1][14];
        temp[2] = round_key[i-1][15];
        temp[3] = round_key[i-1][12];

        // SubWord
        for(int j = 0; j < 4; j++)
            temp[j] = sbox[temp[j]];

        // Rcon
        temp[0] ^= rcon[i-1];

        // 첫 번째 Word
        for(int j = 0; j < 4; j++)
            round_key[i][j] =
                round_key[i-1][j] ^ temp[j];

        // 나머지 3개 Word
        for(int j = 4; j < 16; j++)
            round_key[i][j] =
                round_key[i-1][j] ^ round_key[i][j-4];
    }
}
void add_round_key(unsigned char *state,unsigned char *key[ROUND+1][16]) {
    for(int i = 0; i < 16; i++)
        state[i] ^= key[round][i];
}

void AES_encrypt(unsigned char *msg,unsigned char *key,unsigned char *ct) {
    unsigned char round_key[ROUND+1][16];

    memcpy(ct, msg, 16);
    key_schedule(key, round_key);

    add_round_key(ct, round_key[0]);

    for(int i = 1; i < ROUND; i++) {
        sub_bytes(ct);
        shift_rows(ct);
        mix_columns(ct);
        add_round_key(ct, round_key[i]);
    }

    sub_bytes(ct);
    shift_rows(ct);
    add_round_key(ct, round_key[ROUND]);
}
void AES_decrypt(unsigned char *ct,unsigned char *key,unsigned char *msg) {
    unsigned char round_key[ROUND+1][16];

    memcpy(msg, ct, 16);
    key_schedule(key, round_key);

    add_round_key(msg, round_key[ROUND]);

    for(int i = ROUND-1; i > 0; i--) {
        inv_shift_rows(msg);
        inv_sub_bytes(msg);
        add_round_key(msg, round_key[i]);
        inv_mix_columns(msg);
    }

    inv_shift_rows(msg);
    inv_sub_bytes(msg);
    add_round_key(msg, round_key[0]);
}


int main() {
    unsigned char msg[16] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
    unsigned char key[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    unsigned char expected[16] = {0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a};
    unsigned char ct[16], dmsg[16];
    AES_encrypt(msg,key,ct);
    AES_decrypt(ct,key,dmsg);
    for(int i=0;i<16;i++) printf("%02x",ct[i]);
    printf("\n");
    bool ok=memcmp(ct,expected,16)==0 && memcmp(msg,dmsg,16)==0;
    printf(ok?"success!\n":"fail!\n");
    return !ok;
}

