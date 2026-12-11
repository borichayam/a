#include <iostream>
#include <gmpxx.h>

using namespace std;

struct RSA_PK {
    mpz_class e;
    mpz_class N;
};
struct RSA_SK {
    mpz_class d;
    mpz_class N;
    mpz_class p;
    mpz_class q;
};

mpz_class lcm(mpz_class a, mpz_class b){
    mpz_class r;
    mpz_lcm(r.get_mpz_t(), a.get_mpz_t(), b.get_mpz_t());
    return r;
}
mpz_class nextprime(mpz_class n){
    mpz_class r;
    mpz_nextprime(r.get_mpz_t(), n.get_mpz_t());
    return r;
}
mpz_class mod_inv(mpz_class x, mpz_class mod){
    mpz_class r;
    mpz_invert(r.get_mpz_t(), x.get_mpz_t(), mod.get_mpz_t());
    return r;
}
mpz_class powm(mpz_class base, mpz_class exp, mpz_class mod){
    mpz_class r;
    mpz_powm(r.get_mpz_t(), base.get_mpz_t(), exp.get_mpz_t(), mod.get_mpz_t());
    return r;
}
int cmp(mpz_class A, mpz_class B){
    int r;
    r = mpz_cmp(A.get_mpz_t(), B.get_mpz_t());
    return r;
}
mpz_class urandomb(gmp_randstate_t state, unsigned int bit) {
    mpz_class r;
    mpz_urandomb(r.get_mpz_t(), state, bit);
    return r;
}
size_t sizeinbase(mpz_class op, int base) {
    return mpz_sizeinbase(op.get_mpz_t(), base);
}
mpz_class random_prime(unsigned int bit){
    mpz_class r, p;
    unsigned long seed; // 랜덤성을 위해 추가
    gmp_randstate_t state;

    seed = time(NULL); // 랜덤성을 위해 추가
    gmp_randinit_mt(state);
    gmp_randseed_ui(state, seed); // 랜덤성을 위해 추가

    r = urandomb(state, bit);
    p = nextprime(r);

    if (sizeinbase(p, 2) > bit)
        return random_prime(bit);
    else
        return p;
}
mpz_class gcd(mpz_class a, mpz_class b){
    mpz_class r;
    mpz_gcd(r.get_mpz_t(), a.get_mpz_t(), b.get_mpz_t());
    return r;
}
mpz_class mod(mpz_class n, mpz_class p) {
    mpz_class r;
    mpz_mod(r.get_mpz_t(), n.get_mpz_t(), p.get_mpz_t());
    return r;
}

void RSA_keygen(RSA_PK *pk, RSA_SK *sk, int key_size){
    mpz_class ell;

    // 소수 계산
    sk->p = random_prime(key_size/2);
    sk->q = random_prime(key_size/2);

    /*if(sk->p == sk->q) {
        sk->p = random_prime(key_size/2);
        sk->q = random_prime(key_size/2);
    }*/
    while(cmp(sk->p, sk->q) == 0)
        sk->q = random_prime(key_size/2);

    // N 계산
    sk->N = sk->p * sk->q;
    pk->N = sk->N;
    ell = lcm(sk->p - 1, sk->q - 1);

    // 공개 지수 계산
    pk->e = 0x10001; // 2^16+1

    while(gcd(ell, pk->e) != 1) {
        pk->e = nextprime(pk->e);
    }

    // 개인 지수 계산
    sk->d = mod_inv(pk->e, ell);
}
mpz_class RSA_encrypt(RSA_PK pk, mpz_class msg){
    return powm(msg, pk.e, pk.N);
}
mpz_class RSA_decrypt(RSA_SK sk, mpz_class ct){
    return powm(ct, sk.d, sk.N);
}

mpz_class RSA_sign(RSA_SK sk, mpz_class msg){
    return powm(msg, sk.d, sk.N);
}
bool RSA_verify(RSA_PK pk, mpz_class sig, mpz_class msg){
    mpz_class m = powm(sig, pk.e, pk.N);

    if(cmp(m, msg) == 0) 
        return true;
    else   
        return false;
}

mpz_class RSA_decrypt_CRT(RSA_SK sk, mpz_class ct) {
    mpz_class m1, m2, m;
    mpz_class qi, pi;

    m1 = powm(ct, sk.d, sk.p);
    m2 = powm(ct, sk.d, sk.q);

    qi = mod_inv(sk.q, sk.p);
    pi = mod_inv(sk.p, sk.q);

    m = mod(m1 * sk.q * qi, sk.N) + mod(m2 * sk.p * pi, sk.N);
    m = mod(m, sk.N);

    return m;
}

int main() {
    /* // rand_prime 테스트
    mpz_class x;

    x = random_prime(1024);
    cout << x << endl;

    cout << mpz_probab_prime_p(x.get_mpz_t(), 50) << endl;

    return 0;*/

    RSA_PK pk;
    RSA_SK sk;
    mpz_class msg, ct;
    mpz_class sig;
    bool rop;
    
    cout << "<RSA 암호 알고리즘>" << endl;

    RSA_keygen(&pk, &sk, 2024);
    msg = 0x23423423;
    cout << "msg: " << msg << endl;

    ct = RSA_encrypt(pk, msg);
    cout << "ct: " << ct << endl;

    cout << "decrypt msg: " << RSA_decrypt(sk, ct) << endl;
    if(cmp(RSA_decrypt(sk, ct), msg) == 0) {
        cout << "success! congratulation!" << endl;
    } else {
        cout << "fail... try one more time!" << endl;
    }

    cout << "\n <RSA 전자서명 알고리즘>" << endl;

    msg = 0x143214324234;
    cout << "msg: " << msg << endl;

    sig = RSA_sign(sk, msg);
    cout << "sig: " << sig << endl;

    rop = RSA_verify(pk, sig, msg);
    if(rop) {
        cout << "success! congratulation!" << endl;
    } else if(!rop) {
        cout << "fail... try one more time!" << endl;
    } else {
        cout << "error!" << endl;
    }

    msg = mpz_class{"0x143214324324"};

    
}