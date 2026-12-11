#define BLOCK_SIZE 16

unsigned char msg[] = "Hello this is a test";

int len, pad;

len = ((sizeof(msg) / BLOCK_SIZE) + 1) * BLOCK_SIZE;

unsigned char pmsg[len];

pad = len - sizeof(msg);

for(int i = 0; i < sizeof(msg); i++)
    pmsg[i] = msg[i];

for(int i = sizeof(msg); i < len; i++)
    pmsg[i] = pad;