/* Public recovery fixtures only. Never link this helper into a product.
 * Shares OpenSSL primitives/RFC KAT with the path helper, not Rust HPKE code.
 * Input: exact 180-byte recovery binding, then plaintext or enc||ciphertext.
 * Only the compiled public recipient key is admitted. No caller-selected keys.
 */
#define main path_fixture_main
#include "path_hpke_openssl.c"
#undef main

#define RECOVERY_BINDING 180u
#ifdef RECOVERY_LEGACY_V1
#define RECOVERY_CHUNK 65160u
#define RECOVERY_INFO 230u
#define RECOVERY_AAD 222u
#else
#define RECOVERY_CHUNK 65159u
#define RECOVERY_INFO 241u
#define RECOVERY_AAD 233u
#endif
#define RECOVERY_INPUT (RECOVERY_BINDING + 32u + RECOVERY_CHUNK + 16u)

static uint32_t read32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
        | ((uint32_t)p[2] << 8) | p[3];
}
static int nonzero(const unsigned char *p, size_t n) {
    unsigned char value = 0;
    for (size_t i=0; i<n; ++i) value |= p[i];
    return value != 0;
}
static int recovery_contexts(const unsigned char *binding, unsigned char *info,
                             unsigned char *aad, size_t *plaintext_size) {
#ifdef RECOVERY_LEGACY_V1
    static const unsigned char ip[] = "wobbegong.secure-v1.recovery-hpke-info";
    static const unsigned char ap[] = "wobbegong.secure-v1.recovery-hpke-aad";
    static const unsigned char ids[] = {0,21,0,5};
#else
    static const unsigned char ip[] = "wobbegong.secure-v1.recovery-v2.hpke-info";
    static const unsigned char ap[] = "wobbegong.secure-v1.recovery-v2.hpke-aad";
    static const unsigned char ids[] = {0,28,0,7,0,27,0,7,0,26,0,6};
#endif
    static const unsigned char suite[] = {0,32,0,1,0,1,1};
    unsigned char pk[32];
    uint32_t index=read32(binding+32), count=read32(binding+36), total=read32(binding+40);
    if (sizeof(ip)+sizeof(ids)+sizeof(suite)+RECOVERY_BINDING != RECOVERY_INFO
        || sizeof(ap)+sizeof(ids)+RECOVERY_BINDING != RECOVERY_AAD
        || total==0 || total>1000000u || count==0 || count>16 || index>=count
        || count != (total+RECOVERY_CHUNK-1)/RECOVERY_CHUNK
        || !unhex(PK_R,pk,32) || CRYPTO_memcmp(pk,binding+76,32)!=0
        || !nonzero(binding,32) || !nonzero(binding+44,32)
        || !nonzero(binding+108,32) || !nonzero(binding+140,32)
        || !nonzero(binding+172,8)) return 0;
    size_t remaining=total-index*RECOVERY_CHUNK;
    *plaintext_size=remaining<RECOVERY_CHUNK ? remaining : RECOVERY_CHUNK;
    memcpy(info,ip,sizeof(ip)); memcpy(info+sizeof(ip),ids,sizeof(ids));
    memcpy(info+sizeof(ip)+sizeof(ids),suite,sizeof(suite));
    memcpy(info+sizeof(ip)+sizeof(ids)+sizeof(suite),binding,RECOVERY_BINDING);
    memcpy(aad,ap,sizeof(ap)); memcpy(aad+sizeof(ap),ids,sizeof(ids));
    memcpy(aad+sizeof(ap)+sizeof(ids),binding,RECOVERY_BINDING);
    return 1;
}
static int recovery_open(const unsigned char *binding, const unsigned char *frame, size_t length,
                          unsigned char *out, size_t *out_length) {
    unsigned char info[RECOVERY_INFO],aad[RECOVERY_AAD],changed[RECOVERY_CHUNK+17];
    unsigned char enc[32], wrong_sk[32],scratch[RECOVERY_CHUNK+16];
    size_t expected=0, n=RECOVERY_CHUNK+16;
    EVP_PKEY *key=recipient(), *wrong=NULL;
    int ok=0; unsigned int rejected=0;
    if (!key || !recovery_contexts(binding,info,aad,&expected) || length!=32+expected+16) goto done;
    memcpy(enc,frame,32); memcpy(changed,frame+32,length-32);
    if (!open_hpke(key,enc,info,sizeof(info),aad,sizeof(aad),changed,length-32,out,&n)
        || n!=expected) goto done;
    *out_length=n;
#define RECOVERY_REFUSE(key_, enc_, info_, ilen_, aad_, alen_, ct_, clen_) do { \
    size_t cap=sizeof(scratch); \
    if (open_hpke((key_),(enc_),(info_),(ilen_),(aad_),(alen_),(ct_),(clen_),scratch,&cap)) goto done; \
    ++rejected; \
} while (0)
    for (size_t i=0;i<sizeof(info);++i) {
        info[i]^=1; RECOVERY_REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),changed,length-32); info[i]^=1;
    }
    for (size_t i=0;i<sizeof(aad);++i) {
        aad[i]^=1; RECOVERY_REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),changed,length-32); aad[i]^=1;
    }
    for (size_t i=0;i<sizeof(enc);++i) {
        enc[i]^=1; RECOVERY_REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),changed,length-32); enc[i]^=1;
    }
    /* First/last ciphertext bytes and every tag byte; exhaustive contexts above. */
    for (size_t i=0;i<18;++i) {
        size_t at=i==0 ? 0 : i==1 ? expected-1 : expected+i-2;
        changed[at]^=1; RECOVERY_REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),changed,length-32); changed[at]^=1;
    }
    memset(wrong_sk,0x72,sizeof(wrong_sk));
    wrong=EVP_PKEY_new_raw_private_key_ex(NULL,"X25519",NULL,wrong_sk,sizeof(wrong_sk));
    if (!wrong) goto done;
    RECOVERY_REFUSE(wrong,enc,info,sizeof(info),aad,sizeof(aad),changed,length-32);
    RECOVERY_REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),changed,length-33);
    changed[length-32]=0;
    RECOVERY_REFUSE(key,enc,info,sizeof(info),aad,sizeof(aad),changed,length-31);
    if (rejected!=RECOVERY_INFO+RECOVERY_AAD+53u) goto done;
    ok=1;
done:
    EVP_PKEY_free(wrong); EVP_PKEY_free(key); ERR_clear_error(); return ok;
#undef RECOVERY_REFUSE
}
int main(int argc, char **argv) {
    unsigned char input[RECOVERY_INPUT+1], info[RECOVERY_INFO],aad[RECOVERY_AAD];
    unsigned char output[32+RECOVERY_CHUNK+16], ikm[32];
    size_t size, expected=0, length=sizeof(output)-32;
    if (argc!=2) return 2;
    if (strcmp(argv[1],"known-answer")==0) {
        if (!known_answer()) return 3;
        puts("hpke-rfc9180-a1.1-v1:2"); return 0;
    }
    int sealing=strcmp(argv[1],"seal")==0, opening=strcmp(argv[1],"open")==0;
    int context=strcmp(argv[1],"context")==0;
    if (!sealing && !opening && !context) return 2;
    size=fread(input,1,sizeof(input),stdin);
    if (ferror(stdin) || size<RECOVERY_BINDING || size>RECOVERY_INPUT
        || !feof(stdin) || !recovery_contexts(input,info,aad,&expected)) return 2;
    if (context) {
        if (size!=RECOVERY_BINDING) return 2;
        if (fwrite(info,1,sizeof(info),stdout)!=sizeof(info)
            || fwrite(aad,1,sizeof(aad),stdout)!=sizeof(aad)) return 3;
        return fflush(stdout)==0 ? 0 : 3;
    }
    if (sealing) {
        if (size!=RECOVERY_BINDING+expected) return 2;
        memset(ikm,0x49,sizeof(ikm)); /* Public deterministic fixture entropy only. */
        ikm[0]^=(unsigned char)read32(input+32); /* Distinct public fixture key per chunk. */
        if (!seal(info,sizeof(info),aad,sizeof(aad),input+RECOVERY_BINDING,expected,
                  ikm,output,output+32,&length) || length!=expected+16) return 3;
        length+=32;
    } else if (!recovery_open(input,input+RECOVERY_BINDING,size-RECOVERY_BINDING,output,&length)) return 3;
    if (fwrite(output,1,length,stdout)!=length) return 3;
    return fflush(stdout)==0 ? 0 : 3;
}
