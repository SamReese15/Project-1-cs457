/*----------------------------------------------------------------------------
PA-02: Messaage Digest & Signature using Pipes

FILE:   basim.c

Written By:  Team # 10
     1- Sammi Reese
     2- Hanson Smith

Submitted on:
----------------------------------------------------------------------------*/

#include "../myCrypto.h"

int main ( int argc , char * argv[] )
{
    uint8_t digest[EVP_MAX_MD_SIZE] ;
    int     i , fd_out , fd_ctrl , fd_data  ;
    size_t  mdLen ;
    FILE    *log ;
    EVP_PKEY *amal_pubKey ;
    uint8_t *signature ;
    size_t signature_len ;

    char *developerName = "Sammi Reese Hanson Smith" ;

    printf( "\nThis is Basim's code by '%s'.\n\n" ,  developerName ) ;

    // Check if we got the right number of arguments
    if (argc != 3) {
        printf("Usage: %s <fd_ctrl> <fd_data>\n", argv[0]);
        return 1;
    }
    
    // Convert the file descriptor arguments to integers
    fd_ctrl = strtol(argv[1], NULL, 10);
    fd_data = strtol(argv[2], NULL, 10);
    
    // Open log file to write what we're doing
    log = fopen("logBasim.txt", "w");
    if (!log) {
        printf("Basim: Could not create log file\n");
        return 1;
    }

    fprintf( log , "\nThis is Basim's code by '%s'.\n\n" , developerName ) ;

    fprintf( log , "Basim: I will receive digest from FD %d and file from FD %d\n" ,
                   fd_ctrl , fd_data );

    // Make a new file called bunny.cpy where we'll save the video
    fd_out = open("bunny.cpy", O_CREAT | O_WRONLY | O_TRUNC, S_IRUSR | S_IWUSR);
    if (fd_out < 0) {
        fprintf(log, "Basim: Could not create bunny.cpy file\n");
        fclose(log);
        return 1;
    }

    // Get the file from Amal and compute its hash at the same time
    fprintf( log , "Basim: Starting to receive incoming file and compute its digest\n");

    mdLen = fileDigest(fd_data, fd_out, digest);
    close(fd_out);

    fprintf( log , "\nBasim: Here is locally-computed the digest of the incoming file:\n" );
    BIO_dump_fp( log , digest , mdLen ) ;

    // Load Amal's public key so we can verify her signature
    amal_pubKey = getRSAfromFile("amal_pub_key.pem", 1);
    if (!amal_pubKey) {
        fprintf(log, "Basim: Could not load Amal's public key\n");
        fclose(log);
        return 1;
    }
    fprintf(log, "Basim: Amal's public key loaded successfully\n");

    // Get Amal's signature from the control pipe
    // we read how big the signature is
    if (read(fd_ctrl, &signature_len, sizeof(signature_len)) != sizeof(signature_len)) {
        fprintf(log, "Basim: Could not read signature length\n");
        EVP_PKEY_free(amal_pubKey);
        fclose(log);
        return 1;
    }
    
    // Make space for the signature
    signature = malloc(signature_len);
    if (!signature) {
        fprintf(log, "Basim: Could not allocate memory for signature\n");
        EVP_PKEY_free(amal_pubKey);
        fclose(log);
        return 1;
    }
    
    // Now read the actual signature data
    if (read(fd_ctrl, signature, signature_len) != signature_len) {
        fprintf(log, "Basim: Could not read signature data\n");
        free(signature);
        EVP_PKEY_free(amal_pubKey);
        fclose(log);
        return 1;
    }

    fprintf( log , "\nBasim: I received the following signature from Amal:\n" );
    BIO_dump_fp( log , signature , signature_len ) ;

    // Check if Amal's signature matches our computed hash
    fprintf( log , "\nBasim: I found that Amal's signature is ");
    if ( pubKeyVerify( signature, signature_len, amal_pubKey, digest, mdLen ) )
        fprintf( log , "VALID\n" );
    else
        fprintf( log , "INVALID\n" );

    // Clean up everything we allocated
    free(signature);
    EVP_PKEY_free(amal_pubKey);
    fclose(log);

    return 0 ;
}
