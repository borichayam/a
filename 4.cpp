#include "aes.h"

void AES_CBC_encrypt(
    unsigned char *ct,
    unsigned char *pmsg,
    int len,
    unsigned char *iv,
    unsigned char *key
) {
    unsigned char temp[16];
    unsigned char prev[16];

    memcpy(prev, iv, 16);

    for(int i = 0; i < len; i += 16) {
        for(int j = 0; j < 16; j++)
            temp[j] = pmsg[i+j] ^ prev[j];

        AES_encrypt(temp, key, ct+i);

        memcpy(prev, ct+i, 16);
    }
}
void AES_CBC_decrypt(
    unsigned char *pmsg,
    unsigned char *ct,
    int len,
    unsigned char *iv,
    unsigned char *key
) {
    unsigned char temp[16];
    unsigned char prev[16];

    memcpy(prev, iv, 16);

    for(int i = 0; i < len; i += 16) {
        AES_decrypt(ct+i, key, temp);

        for(int j = 0; j < 16; j++)
            pmsg[i+j] = temp[j] ^ prev[j];

        memcpy(prev, ct+i, 16);
    }
}

int main() {
    unsigned char iv[16] = {};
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
    AES_CBC_encrypt(ct, pmsg, len, iv, key);

    // decrypt
    AES_CBC_decrypt(dmsg, ct, len, iv, key);

    // padding off
    int num = dmsg[len-1];

    for(int i = 0; i < len-num; i++)
        printf("%c", dmsg[i]);
    printf("\n");
    bool ok = memcmp(pmsg, dmsg, len) == 0;
    printf(ok ? "success!\n" : "fail!\n");
    return !ok;
}

