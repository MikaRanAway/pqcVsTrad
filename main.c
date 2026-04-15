#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#include <oqs/kem_bike.h>
#include <oqs/kem_hqc.h>
#include <time.h>
#include <sys/resource.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/rand.h>

// Algorithm names for liboqs
#define mlKem768 OQS_KEM_alg_ml_kem_768
#define hqc192 OQS_KEM_alg_hqc_192
#define mceliece460896f OQS_KEM_alg_classic_mceliece_460896f
#define bikel3 OQS_KEM_alg_bike_l3


typedef struct {
	struct timespec start;
	struct timespec end;
} stopwatch;

void timer_start(stopwatch *watch){
	clock_gettime(CLOCK_MONOTONIC, &watch->start);
}

double timer_end(stopwatch *watch){
	clock_gettime(CLOCK_MONOTONIC, &watch->end);
	return (watch->end.tv_sec - watch->start.tv_sec) + ((watch->end.tv_nsec - watch->start.tv_nsec)/1e9);
}

void runRSA(){
    //KEYGEN----------------------------
    printf("Algorithm : RSA7680\n");
    //Declares key container for RSA
    EVP_PKEY *pkey = NULL;

    //Creates context for the key container, telling it we want a RSA key
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);

    //Makes a new stopwatch
    stopwatch s;

    //Starts stopwatch before keygen
    timer_start(&s);

    //Will run for a while
    for(int i = 0; i < 1000; i++){
        //Essentially initializes key generation mode
        EVP_PKEY_keygen_init(ctx);
        //Set bit size to 7680 to choose rsa7680
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 7680);
        //Actually the keygen
        EVP_PKEY_keygen(ctx, &pkey);
        
        //Frees every key generated if its not the last iteration
        if(i < 999){
            EVP_PKEY_free(pkey);
            pkey = NULL;
        }
    }

    printf("Public key size  : %d bytes\n", i2d_PublicKey(pkey, NULL));
    printf("Secret key size  : %d bytes\n", i2d_PrivateKey(pkey, NULL));
    //Since RSA cipher text is always the rsa bit strenght / 8 bytes, thats what we do here too
    printf("Ciphertext size  : %d bytes\n\n", EVP_PKEY_get_bits(pkey) / 8);

    printf("Key Gen Avg Time(s): %.6f\n\n", timer_end(&s) / 1000);

    //Our example plain text will be 32 bytes
    //Cipher should be 960 bytes since 7680 / 8 is 960
    unsigned char plainText[32], cipherText[960];
    size_t cipherTextLength = sizeof(cipherText);

    //Fill plain text with random bytes to be encrypted
    RAND_bytes(plainText, sizeof(plainText));

    //ENCRYPTION-----------------
    //New context for key
    EVP_PKEY_CTX *encCtx = EVP_PKEY_CTX_new(pkey, NULL);
    //Initialize it
    EVP_PKEY_encrypt_init(encCtx);
    //Use OAEP
    EVP_PKEY_CTX_set_rsa_padding(encCtx, RSA_PKCS1_OAEP_PADDING);

    //Start timer before encapsulation method
    timer_start(&s)

    for(int i = 0; i < 1000; i++){
        ct_len = sizeof(cipherText);
        EVP_PKEY_encrypt(encCtx, cipherText, &cipherTextLength, plainText, sizeof(plainText));
    }

    printf("Key Encryption Avg Time(s): %.6f\n\n", timer_end(&s) / 1000);

    // DECRYPT --------------------------------
    unsigned char decrypt[32];

    size_t decryptedLength = sizeof(decrypt);

    //Set context for decryption now
    EVP_PKEY_CTX *decryptCtx = EVP_PKEY_CTX_new(pkey, NULL);
    //Initialize it
    EVP_PKEY_decrypt_init(decryptCtx);
    //Use same padding
    EVP_PKEY_CTX_set_rsa_padding(decryptCtx, RSA_PKCS1_OAEP_PADDING);

    //Start timer before decrypt
    timer_start(&s);

    for(int i = 0; i < 1000; i++){
        decryptedLength = sizeof(decrypt);
        //Decrypt!
        EVP_PKEY_decrypt(decryptCtx, decrypt, &decryptedLength, cipherText, cipherTextLength);
    }

    printf("Key Decryption Avg Time(s): %.6f\n\n", timer_end(&s) / 1000);

    printf("===========================================================\n\n");

    //Free all memories
    EVP_PKEY_CTX_free(encCtx);
    EVP_PKEY_CTX_free(decryptCtx);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
}

void runECDH(){
    printf("Algorithm : ECDHP483\n");

    stopwatch s;
    //Initialize two keys
    EVP_PKEY *pkeyA = NULL, *pkeyB = NULL;

    //EC key gen consists of first generating a the curve, then the keys from the curve

    //Generating the curve context for param generation
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY_paramgen_init(pctx);

    //p384 is NID_secp384r1
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_secp384r1);

    //Generate params object for the curve
    EVP_PKEY *params = NULL;
    EVP_PKEY_paramgen(pctx, &params);

    //Free Context for params
    EVP_PKEY_CTX_free(pctx);

    printf("Public key size  : %d bytes\n", i2d_PublicKey(pkeyA, NULL));
    printf("Secret key size  : %d bytes\n", i2d_PrivateKey(pkeyA, NULL));
    //No Cipher text since they are both computing the key themselves

    //KEYGEN-------------------

    //Create context from params object. This makes sure all keys generated are from the p-384 curve
    EVP_PKEY_CTX *keygenCTX = EVP_PKEY_CTX_new(params, NULL);

    //Start timer before keygen
    timer_start(&s);

    for (int i = 0; i < 1000; i++){
        //Initialize context state every iteration
        EVP_PKEY_keygen_init(keygenCTX);
        
        //We are only testing keygen on one of the pcs. Ideally this would be be both computers generating this
        EVP_PKEY_keygen(kctx, &pkeyA);

        //If its not the last key, we free the mem
        if(i < 999){
            EVP_PKEY_free(pkeyA);
            pkeyA = NULL;
        }
    }

    printf("Key Gen Avg Time(s): %.6f\n\n", timer_end(&s) / 1000);

    //Then we need to generate a key for Bob too since alice is keyA
    EVP_PKEY_keygen_init(keygenCTX);
    EVP_PKEY_keygen(keygenCTX, &pkeyB);

    //KEY DERIVATION---------------------------------------------
    //Secret is always 48 bytes in ecdhp384
    unsigned char secret[48];
    size_t secretLength = sizeof(secret);

    //Create the derive context
    EVP_PKEY_CTX *deriveCTX = EVP_PKEY_CTX_new(pkeyA, NULL);
    EVP_PKEY_derive_init(deriveCTX);

    //Set Bobs key as the peer to keyA so that it will use pkeyB to derive the shared secret
    EVP_PKEY_derive_set_peer(deriveCTX, pkeyB);

    timer_start(&s);

    for (int i = 0; i < 1000; i++){
        //Reset length since it gets overwritten
        secretLength = sizeof(secret);
        EVP_PKEY_derive(deriveCTX, secret, &secretLength);
    }

    printf("Key Decryption Avg Time(s): %.6f\n\n", timer_end(&s) / 1000);

    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(pkey_a);
    EVP_PKEY_free(pkey_b);
    // Free the params object that held the P-384 curve definition
    EVP_PKEY_free(params);
    
    printf("===========================================================\n\n");
}

void run_kem(const char *alg_name) {
    OQS_KEM *kem = OQS_KEM_new(alg_name);
    if (kem == NULL) {
        fprintf(stderr, "Algorithm not supported: %s\n", alg_name);
        return;
    }

    printf("Algorithm : %s\n", alg_name);
    printf("Public key size  : %zu bytes\n", kem->length_public_key);
    printf("Secret key size  : %zu bytes\n", kem->length_secret_key);
    printf("Ciphertext size  : %zu bytes\n", kem->length_ciphertext);
    printf("Shared secret    : %zu bytes\n\n", kem->length_shared_secret);

    uint8_t *public_key    = malloc(kem->length_public_key);
    uint8_t *secret_key    = malloc(kem->length_secret_key);
    uint8_t *ciphertext    = malloc(kem->length_ciphertext);
    uint8_t *shared_secret_enc = malloc(kem->length_shared_secret);
    uint8_t *shared_secret_dec = malloc(kem->length_shared_secret);

    if (!public_key || !secret_key || !ciphertext || !shared_secret_enc || !shared_secret_dec) {
        fprintf(stderr, "Memory allocation failed for %s\n", alg_name);
        goto cleanup;
    }

    OQS_STATUS rc;
    stopwatch s;

    //Start stopwatch before keypair
    timer_start(&s);
    for(int i = 0; i < 1000; i++){
    rc = OQS_KEM_keypair(kem, public_key, secret_key);
    }

    //Prints keygen time divided by 1000 since command was run 1000 times
    printf("Key Gen Avg Time(s): %.6f\n\n", timer_end(&s) / 1000);

    if (rc != OQS_SUCCESS) { fprintf(stderr, "Keypair failed\n"); goto cleanup; }

    //Starts stopwatch before key encapsulation
    timer_start(&s);
    for(int i = 0; i < 1000; i++){
    rc = OQS_KEM_encaps(kem, ciphertext, shared_secret_enc, public_key);
    }

    //Prints key encaps time
    printf("Key Encapsulation Avg Time(s): %.6f\n\n", timer_end(&s) / 1000);

    if (rc != OQS_SUCCESS) { fprintf(stderr, "Encaps failed\n"); goto cleanup; }

    //Starts stopwatch before key decapsulation
    timer_start(&s);
    for(int i = 0; i < 1000; i++){
    rc = OQS_KEM_decaps(kem, shared_secret_dec, ciphertext, secret_key);
    }

    //Prints key decaps time
    printf("Key Decapsulation Avg Time(s): %.6f\n\n", timer_end(&s) / 1000);

    if (rc != OQS_SUCCESS) { fprintf(stderr, "Decaps failed\n"); goto cleanup; }

    if (memcmp(shared_secret_enc, shared_secret_dec, kem->length_shared_secret) == 0) {
        printf("[OK] Shared secrets match for %s\n\n", alg_name);
    } else {
        printf("[FAIL] Shared secrets DO NOT match for %s\n\n", alg_name);
    }

    //Print divider
    printf("===========================================================\n\n");

cleanup:
    free(public_key);
    free(secret_key);
    free(ciphertext);
    free(shared_secret_enc);
    free(shared_secret_dec);
    OQS_KEM_free(kem);
}

int main(void) {
    OQS_init();

    run_kem(mlKem768);
    run_kem(hqc192);
    run_kem(mceliece460896f);
    run_kem(bikel3);

    OQS_destroy();
    return 0;
}
