#include "aes.h"



void int2bnd(
    unsigned int n,
    unsigned char *begin,
    unsigned char *end
) {
    while(end != begin) {
        --end;

        *end = n & 0xFF;

        n >>= 8;
    }
}
void AES_CTR_encrypt(
    unsigned char *ct,
    unsigned char *pmsg,
    int len,
    unsigned char *iv,
    unsigned char *key
) {
    unsigned char ivNctr[16];
    unsigned char keystream[16];

    memcpy(ivNctr, iv, 12);

    unsigned int counter = 1;

    for(int i = 0; i < len; i += 16) {
        int2bnd(counter, ivNctr+12, ivNctr+16);

        AES_encrypt(ivNctr, key, keystream);

        for(int j = 0; j < 16; j++)
            ct[i+j] = pmsg[i+j] ^ keystream[j];

        counter++;
    }
}
void AES_CTR_decrypt(
    unsigned char *pmsg,
    unsigned char *ct,
    int len,
    unsigned char *iv,
    unsigned char *key
) {
    AES_CTR_encrypt(pmsg, ct, len, iv, key);
}



int main() {
    unsigned char iv[12] = {};
    unsigned char key[16] = {};
    unsigned char msg[] = "Single block msg";

    int len = ((sizeof(msg)/16)+1)*16;
    int pad = len - sizeof(msg);

    unsigned char pmsg[len];
    unsigned char ct[len];
    unsigned char dmsg[len];

    // padding on
    for(int i = 0; i < sizeof(msg); i++)
        pmsg[i] = msg[i];

    for(int i = sizeof(msg); i < len; i++)
        pmsg[i] = pad;

    // encrypt
    AES_CTR_encrypt(ct, pmsg, len, iv, key);

    // decrypt
    AES_CTR_decrypt(dmsg, ct, len, iv, key);

    // padding off
    int num = dmsg[len-1];

    for(int i = 0; i < len-num; i++)
        printf("%c", dmsg[i]);
    printf("\n");
    bool ok = memcmp(pmsg, dmsg, len) == 0;
    printf(ok ? "success!\n" : "fail!\n");
    return !ok;
}

