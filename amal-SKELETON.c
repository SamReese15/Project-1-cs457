/*----------------------------------------------------------------------------
PA-02: Messaage Digest & Signature using Pipes

FILE:   amal.c

Written By:  Team # 10
     1- Sammi Reese
     2- Hanson Smith

Submitted on:
----------------------------------------------------------------------------*/

#include "../myCrypto.h"

int main(int argc, char *argv[])
{
    uint8_t digest[EVP_MAX_MD_SIZE];
    int i, fd_in, fd_ctrl, fd_data;
    FILE *log;

    char *developerName = "Sammi Reese Hanson Smith";

    printf("\nThis is Amal's code by '%s'\n\n", developerName);

    // Get the FD arguments from the dispatcher & create  the log file
    int fd_ctrl = atoi(argv[1]);
    int fd_data = atoi(argv[2]);

    log = fopen("amal/logAmal.txt", "w");
    if (!log)
    {
        fprintf(stderr, "This is Amal. Could not create log file\n");
        exit(-1);
    }
    fprintf(log, "\nThis is Amal's code by '%s'.\n\n", developerName);

    fprintf(log, "Amal: I will send digest to FD %d and file to FD %d\n",
            fd_ctrl, fd_data);

    // Open the bunny.mp4 file and call fileDigest() to compute its hash value in the digest[]
    fd_in = open("bunny.mp4", O_RDONLY);
    if (fd_in < 0)
    {
        fprintf(stderr, "Could not open bunny.mp4\n");
        exit(-1);
    }

    size_t mdLen = fileDigest(fd_in, fd_data, digest);

    fprintf(log, "\nAmal: Here is the digest of the file:\n");
    BIO_dump_fp(log, digest, mdLen);

    // Get Amal's RSA private key generated outside this program using the opessl tool
    EVP_PKEY *rsa_privK = getRSAfromFile("amal_privkey.pem", 0);
    if (!rsa_privK) {
        fprintf(stderr, "Failed to load private key\n");
        exit(-1);
    }
    // Call privKeySign() to sign the digest using Amal's private key
    uint8_t *signature = NULL;
    size_t signature_len;

    if (!privKeySign(&signature, &signature_len, rsa_privK, digest, mdLen))
    {
        fprintf(log, "Unable to sign digest using Amal's Private key\n");
        EVP_PKEY_free(rsa_privK);
        exit(-1);
    }

    fprintf(log, "\nAmal: Here is my signature on the file:\n");
    BIO_dump_fp(log, signature, signature_len);

    // send the signature to Basim via the Control Pipe as a stream of bytes
    // First its length, then the signature itself
    if (write(fd_ctrl, &signature_len, sizeof(signature_len)) != sizeof(signature_len)) {
        fprintf(stderr, "Failed to write signature length\n");
    }

    if (write(fd_ctrl, signature, signature_len) != signature_len) {
        fprintf(stderr, "Failed to write signature\n");
    }

    // Close all files & Free all dynamically allocated objects
    EVP_PKEY_free(rsa_privK);
    free(signature);
    close(fd_in);
    fclose(log);
    return 0;
}
