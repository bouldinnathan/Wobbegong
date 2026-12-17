/* Source-only, public-fixture HPKE interoperability. Never link into a client.
 * Cryptography is OpenSSL's native RFC 9180 API, not an HPKE reimplementation.
 * RFC control data: https://www.rfc-editor.org/rfc/rfc9180.html#appendix-A.1.1
 * All keys/IKM/plaintexts here are PUBLIC TEST DATA; no caller-selected keys.
 */
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INNER 65423u
#define MAX_FRAME 65478u
#define INFO_LEN 90u
#define AAD_LEN 109u
static const OSSL_HPKE_SUITE SUITE = {0x0020, 0x0001, 0x0001};
static const char *SK_R = "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8";
static const char *PK_R = "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d";
static const size_t SIZES[3] = {1, 257, MAX_INNER};
static const uint64_t EPOCHS[3] = {UINT64_C(0x0102030405060708), UINT64_C(0x8877665544332211), UINT64_MAX};
static const uint64_t EXPIRIES[3] = {UINT64_C(0x1122334455667788), UINT64_C(0xfedcba9876543210), UINT64_MAX};
static const unsigned char DIRECTIONS[3] = {1, 2, 1};

static int unhex(const char *hex, unsigned char *out, size_t length) {
    if (strlen(hex) != length * 2) return 0;
    for (size_t i = 0; i < length; ++i) {
        const char *digits = "0123456789abcdef";
        const char *a = strchr(digits, hex[i*2]), *b = strchr(digits, hex[i*2+1]);
        if (a == NULL || b == NULL) return 0;
        out[i] = (unsigned char)(((a-digits) << 4) | (b-digits));
    }
    return 1;
}
static void hexout(const unsigned char *data, size_t length) {
    for (size_t i = 0; i < length; ++i) printf("%02x", (unsigned int)data[i]);
}
static void be64(unsigned char *out, uint64_t value) {
    for (size_t i = 0; i < 8; ++i) out[i] = (unsigned char)(value >> (56 - 8*i));
}
static EVP_PKEY *recipient(void) {
    unsigned char sk[32];
    if (!unhex(SK_R, sk, sizeof(sk))) return NULL;
    return EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL, sk, sizeof(sk));
}
static void contexts(unsigned int id, unsigned char info[INFO_LEN], unsigned char aad[AAD_LEN]) {
    static const unsigned char info_prefix[] = "wobbegong.secure-v1.route-info";
    static const unsigned char aad_prefix[] = "wobbegong.secure-v1.route-aad";
    static const unsigned char info_ids[] = {0,23,0,1,0,32,0,1,0,1};
    static const unsigned char aad_ids[] = {0,23,0,1,0,1};
    memcpy(info, info_prefix, sizeof(info_prefix));
    memcpy(info+sizeof(info_prefix), info_ids, sizeof(info_ids));
    (void)unhex(PK_R, info+41, 32);
    be64(info+73, EPOCHS[id]); info[81] = DIRECTIONS[id];
    be64(info+82, EXPIRIES[id]);
    memcpy(aad, aad_prefix, sizeof(aad_prefix));
    memcpy(aad+sizeof(aad_prefix), aad_ids, sizeof(aad_ids));
    memset(aad+36, (int)(0x31+id), 32); memset(aad+68, (int)(0x51+id), 32);
    aad[100] = 0; be64(aad+101, EXPIRIES[id]);
}
static void plaintext(unsigned int id, unsigned char *out) {
    for (size_t i = 0; i < SIZES[id]; ++i) out[i] = (unsigned char)(i*73+id*17);
}
static int seal(const unsigned char *info, size_t ilen, const unsigned char *aad, size_t alen,
                const unsigned char *pt, size_t plen, const unsigned char ikm[32],
                unsigned char enc[32], unsigned char *ct, size_t *clen) {
    unsigned char pk[32]; size_t elen = 32;
    OSSL_HPKE_CTX *ctx = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, SUITE,
                                        OSSL_HPKE_ROLE_SENDER, NULL, NULL);
    int ok = ctx != NULL && unhex(PK_R, pk, 32)
        && OSSL_HPKE_CTX_set1_ikme(ctx, ikm, 32)
        && OSSL_HPKE_encap(ctx, enc, &elen, pk, 32, info, ilen) && elen == 32
        && OSSL_HPKE_seal(ctx, ct, clen, aad, alen, pt, plen);
    OSSL_HPKE_CTX_free(ctx); return ok;
}
/* Return the authentication result separately from plaintext equality. */
static int open_hpke(EVP_PKEY *key, const unsigned char *enc,
                     const unsigned char *info, size_t ilen, const unsigned char *aad, size_t alen,
                     const unsigned char *ct, size_t clen, unsigned char *out, size_t *olen) {
    OSSL_HPKE_CTX *ctx = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, SUITE,
                                        OSSL_HPKE_ROLE_RECEIVER, NULL, NULL);
    int ok = ctx != NULL && OSSL_HPKE_decap(ctx, enc, 32, key, info, ilen)
        && OSSL_HPKE_open(ctx, out, olen, aad, alen, ct, clen);
    OSSL_HPKE_CTX_free(ctx); ERR_clear_error(); return ok;
}
static size_t frame_header(unsigned char *out, size_t combined) {
    out[0]=0xa2; out[1]=0; out[2]=23; out[3]=1;
    if (combined <= 255) { out[4]=0x58; out[5]=(unsigned char)combined; return 6; }
    out[4]=0x59; out[5]=(unsigned char)(combined >> 8); out[6]=(unsigned char)combined;
    return 7;
}
static int seal_case(unsigned int id, unsigned char *frame, size_t *length) {
    unsigned char info[INFO_LEN], aad[AAD_LEN], pt[MAX_INNER], ikm[32], enc[32], ct[MAX_INNER+16];
    size_t clen=sizeof(ct); contexts(id, info, aad); plaintext(id, pt);
    memset(ikm, (int)(0x41+id), sizeof(ikm));
    if (!seal(info, sizeof(info), aad, sizeof(aad), pt, SIZES[id], ikm, enc, ct, &clen)
        || clen != SIZES[id]+16) return 0;
    size_t header = frame_header(frame, 32+clen);
    memcpy(frame+header, enc, 32); memcpy(frame+header+32, ct, clen);
    *length = header+32+clen; return 1;
}
static int known_answer(void) {
    unsigned char ikme[32], ikmr[32], pk[32], wanted_pk[32], enc[32], wanted_enc[32];
    unsigned char info[20], pt[29], aad[7], ct[45], expected[45], opened[45];
    size_t pklen=32, elen=32, clen=sizeof(ct), olen=sizeof(opened);
    EVP_PKEY *key=NULL; OSSL_HPKE_CTX *sender=NULL, *receiver=NULL; int ok=0;
    const char *cts[2] = {
        "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
        "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84"};
    if (!unhex("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",ikme,32)
        || !unhex("6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",ikmr,32)
        || !unhex("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",wanted_enc,32)
        || !unhex("4f6465206f6e2061204772656369616e2055726e",info,sizeof(info))
        || !unhex("4265617574792069732074727574682c20747275746820626561757479",pt,sizeof(pt))
        || !OSSL_HPKE_keygen(SUITE,pk,&pklen,&key,ikmr,32,NULL,NULL)
        || pklen != 32 || !unhex(PK_R,wanted_pk,32) || memcmp(pk,wanted_pk,32)!=0) goto done;
    sender=OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE,SUITE,OSSL_HPKE_ROLE_SENDER,NULL,NULL);
    receiver=OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE,SUITE,OSSL_HPKE_ROLE_RECEIVER,NULL,NULL);
    if (!sender || !receiver || !OSSL_HPKE_CTX_set1_ikme(sender,ikme,32)
        || !OSSL_HPKE_encap(sender,enc,&elen,pk,32,info,sizeof(info)) || elen!=32
        || memcmp(enc,wanted_enc,32)!=0
        || !OSSL_HPKE_decap(receiver,enc,32,key,info,sizeof(info))) goto done;
    for (unsigned int seq=0; seq<2; ++seq) {
        memcpy(aad,"Count-0",sizeof(aad)); aad[6]=(unsigned char)('0'+seq);
        clen=sizeof(ct); olen=sizeof(opened);
        if (!unhex(cts[seq],expected,sizeof(expected))
            || !OSSL_HPKE_seal(sender,ct,&clen,aad,sizeof(aad),pt,sizeof(pt)) || clen!=sizeof(ct)
            || memcmp(ct,expected,clen)!=0
            || !OSSL_HPKE_open(receiver,opened,&olen,aad,sizeof(aad),ct,clen)
            || olen!=sizeof(pt) || memcmp(opened,pt,sizeof(pt))!=0) goto done;
    }
    ok=1;
done:
    EVP_PKEY_free(key); OSSL_HPKE_CTX_free(sender); OSSL_HPKE_CTX_free(receiver); return ok;
}
static int receive_case(unsigned int id, const unsigned char *frame, size_t length) {
    unsigned char expected_header[7], info[INFO_LEN], aad[AAD_LEN], changed[INFO_LEN];
    unsigned char pt[MAX_INNER], out[MAX_INNER+17], enc[32], ct[MAX_INNER+17];
    size_t clen=SIZES[id]+16, header=frame_header(expected_header,32+clen), olen=sizeof(out);
    size_t count=0; EVP_PKEY *key=recipient(), *wrong=NULL; int ok=0;
    if (!key || length!=header+32+clen || memcmp(frame,expected_header,header)!=0) goto done;
    contexts(id,info,aad); plaintext(id,pt); memcpy(enc,frame+header,32); memcpy(ct,frame+header+32,clen);
    if (!open_hpke(key,enc,info,sizeof(info),aad,sizeof(aad),ct,clen,out,&olen)
        || olen!=SIZES[id] || memcmp(out,pt,olen)!=0) goto done;
#define REFUSE(key_, enc_, info_, ilen_, aad_, alen_, ct_, clen_) do { \
    olen=sizeof(out); \
    if (open_hpke((key_),(enc_),(info_),(ilen_),(aad_),(alen_),(ct_),(clen_),out,&olen)) goto done; \
    ++count; \
} while(0)
    for (size_t i=0;i<sizeof(info);++i) { info[i]^=1; REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),ct,clen); info[i]^=1; }
    for (size_t i=0;i<sizeof(aad);++i) { aad[i]^=1; REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),ct,clen); aad[i]^=1; }
    for (size_t i=0;i<32;++i) { enc[i]^=1; REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),ct,clen); enc[i]^=1; }
    for (size_t i=0;i<clen;++i) {
        if (clen>512 && i>=2 && i!=clen/2 && i<clen-17) continue;
        ct[i]^=1; REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),ct,clen); ct[i]^=1;
    }
    unsigned char wrong_sk[32]; memset(wrong_sk,0x99,sizeof(wrong_sk));
    wrong=EVP_PKEY_new_raw_private_key_ex(NULL,"X25519",NULL,wrong_sk,sizeof(wrong_sk));
    if (!wrong) goto done;
    REFUSE(wrong,enc,info,sizeof(info),aad,sizeof(aad),ct,clen);
    REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),ct,clen-1);
    ct[clen]=0; REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),ct,clen+1);
    memcpy(changed,info,sizeof(info)); memmove(changed+31,changed+33,sizeof(info)-33);
    REFUSE(key,enc,changed,sizeof(info)-2,aad,sizeof(aad),ct,clen);
    unsigned char legacy_aad[AAD_LEN]; memcpy(legacy_aad,aad,sizeof(aad));
    memmove(legacy_aad+30,legacy_aad+32,sizeof(aad)-32);
    REFUSE(key,enc,info,sizeof(info),legacy_aad,sizeof(aad)-2,ct,clen);
    info[81]^=3; REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),ct,clen); info[81]^=3;
    if (count != (id==0 ? 254u : id==1 ? 510u : 257u)) goto done;
    printf("hpke-open-v1:%u:%zu\n",id,count); ok=1;
#undef REFUSE
done:
    EVP_PKEY_free(wrong); EVP_PKEY_free(key); return ok;
}
int main(int argc, char **argv) {
    unsigned char frame[MAX_FRAME+1]; size_t length=0; unsigned int id=0; int ok=0;
    if (argc!=2) return 2;
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) return 3;
    if (!OSSL_HPKE_suite_check(SUITE)) return 3;
    if (strcmp(argv[1],"known-answer")==0) {
        if (!known_answer()) return 1;
        return puts("hpke-rfc9180-a1.1-v1:2")<0 ? 1 : 0;
    }
    if (strcmp(argv[1],"vectors")==0) {
        if (!known_answer()) return 1;
        puts("wobbegong-path-hpke-interop-v1\npublic-test-data-only");
        for (id=0;id<3;++id) {
            unsigned char info[INFO_LEN],aad[AAD_LEN]; contexts(id,info,aad);
            if (!seal_case(id,frame,&length)) return 1;
            printf("case%u ",id); hexout(info,sizeof(info)); putchar(' ');
            hexout(aad,sizeof(aad)); putchar(' '); hexout(frame,length); putchar('\n');
        }
        return ferror(stdout) ? 1 : 0;
    }
    if (strlen(argv[1])!=6 || argv[1][5]<'0' || argv[1][5]>'2') return 2;
    id=(unsigned int)(argv[1][5]-'0');
    if (strncmp(argv[1],"seal-",5)==0) {
        if (!seal_case(id,frame,&length)) return 1;
        ok=fwrite(frame,1,length,stdout)==length;
    } else if (strncmp(argv[1],"open-",5)==0) {
        length=fread(frame,1,sizeof(frame),stdin);
        if (ferror(stdin) || length>MAX_FRAME) return 2;
        ok=receive_case(id,frame,length);
    } else return 2;
    return ok ? 0 : 1;
}
