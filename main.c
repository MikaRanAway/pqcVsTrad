#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#include <oqs/kem_bike.h>
#include <oqs/kem_hqc.h>
#include <time.h>
#include <sys/resource.h>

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

double getMemUsage () {
	struct rusage usage;
	getrusage(RUSAGE_SELF, &usage);
	return usage.ru_maxrss;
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

    //Record Mem Use before
    
    double beforeMem = getMemUsage();
    printf("Maximum RSS before OPS = %.2f\n", beforeMem);

    //Start stopwatch before keypair
    timer_start(&s);
    for(int i = 0; i < 1000; i++){
    rc = OQS_KEM_keypair(kem, public_key, secret_key);
    }

    //Print Mem use right after keypair
    printf("Max RSS after - before (Keygen) = %.2f Bytes", (getMemUsage() - beforeMem)); 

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
