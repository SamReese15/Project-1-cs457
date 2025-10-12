/*----------------------------------------------------------------------------
My Cryptographic Library

FILE:   myCrypto.c

Written By:  Team # 10
     1- Sammi Reese
     2- Hanson Smith

Submitted on:
----------------------------------------------------------------------------*/

#include "myCrypto.h"

//***********************************************************************
// pLAB-01
//***********************************************************************

void handleErrors( char *msg)
{
    fprintf( stderr , "\n%s\n" , msg ) ;
    ERR_print_errors_fp(stderr);
    exit(-1);
}

unsigned encrypt(uint8_t *pPlainText, unsigned plainText_len, const uint8_t *key, const uint8_t *iv, uint8_t *pCipherText)
{
    int status;
    unsigned len = 0, encryptedLen = 0;

    /* create and initalize the context*/
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
    {
        handleErrors("encrypt: failed to create CTX");
    }

    //initialize the encryption operation
    status = EVP_EncryptInit_ex( ctx, ALGORITHM(), NULL, key, iv);
    if (status != 1) {
        handleErrors("encrypt: failed to EncryptInit_ex");
    }

    //call EncryptUpdate as many times as needed (inside a loop) to perform regular encryption
    status = EVP_EncryptUpdate(ctx, pCipherText, &len, pPlainText, plainText_len);
    if (status != 1) {
        handleErrors("encrypt: failed to EncryptUpdate");
    }
    encryptedLen += len;

    //if additional ciphertext may still be generated
    //the pCipherText pointer must first advanced forward
    pCipherText += len;

    //finalize the encryption
    status = EVP_EncryptFinal_ex( ctx, pCipherText, &len);
    if (status != 1) {
        handleErrors("encrypt: failed to EncryptFinal_ex");
    }
    encryptedLen += len; // len could be 0 if none was generated

    /*clean up*/
    EVP_CIPHER_CTX_free(ctx);

    return encryptedLen;
}

//-----------------------------------------------------------------------------
//Decrypt the cipher text stored at 'pCipherText' into the
//caller-allocated memory at 'pDecryptedText'
//Caller must allocate sufficient memory for the decrypted text
//Returns size of the decrypted text in bytes

unsigned decrypt(uint8_t *pCipherText, unsigned cipherText_len, const uint8_t *key, const uint8_t *iv, uint8_t *pDecryptedText)
{
    int status;
    unsigned len = 0, decryptedLen = 0;

    /* Create and intialize the context*/
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        handleErrors("decrypt: failed to create CTX");

    //initalize the decryption operation
    status = EVP_DecryptInit_ex(ctx, ALGORITHM(), NULL, key, iv);
    if (status != 1)
        handleErrors("decrypt: failed to DecryptInit_ex");

    //Call DecryptUpdate as many times as needed (ex. inside a loop)
    //to perform regular decryption
    status = EVP_DecryptUpdate(ctx, pDecryptedText, &len, pCipherText, cipherText_len);
    if (status != 1)
        handleErrors("decrypt: failed to DecryptUpdate");
    decryptedLen += len;

    //If additional decrypted text may still be generated,
    //the pDecrypted pointer must be first advanced forward
    pDecryptedText += len;

    //finalize decryption
    status = EVP_DecryptFinal_ex(ctx, pDecryptedText, &len);
    if (status != 1)
    handleErrors("decrypt: failed to DecryptFinal_ex");

/* clean up */
EVP_CIPHER_CTX_free(ctx);

return decryptedLen;

}

//***********************************************************************
// PA-02
//***********************************************************************
// Sign the 'inData' array into the 'sig' array using the private 'privKey'
// 'inLen' is the size of the input array in bytes.
// the '*sig' pointer will be allocated memory large enough to store the signature
// report the actual length in bytes of the result in 'sigLen'
//
// Returns:
//    1 on success, or 0 on ANY REASON OF FAILURE

int privKeySign( uint8_t **sig , size_t *sigLen , EVP_PKEY  *privKey ,
                 uint8_t *inData , size_t inLen )
{
    // Guard against incoming NULL pointers
    if (!sig || !sigLen || !privKey || !inData) {
        return 0;
    }
    // Create and Initialize a context for RSA private-key signing
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(privKey, NULL);
    if (!ctx) {
        handleErrors("PrivKeySign: Failed to create ctx");
        return 0;
    }

    if (EVP_PKEY_sign_init(ctx) <= 0) {
        handleErrors("PrivKeySign: Failed to sign init");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) < 0) {
        handleErrors("PrivKeySign: Failed to set padding");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    // Determine how big the size of the signature could be
    size_t cipherLen;
    if (EVP_PKEY_sign(ctx, NULL, &cipherLen, inData, inLen) <= 0){
        handleErrors("PrivKeySign: Failed to determine size of signature");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    // Next allocate memory for the ciphertext
    *sig = malloc(cipherLen);
    if (!*sig) {
        handleErrors("PrivKeySign: Could not allocate memory for signature");
        EVP_PKEY_CTX_free(ctx);
    }
    *sigLen = cipherLen;
    // Now, actually sign the inData using EVP_PKEY_sign( )
    if (EVP_PKEY_sign(ctx, *sig, sigLen, inData, inLen) <= 0) {
        handleErrors("PrivKeySign: Failed to sign the inData");
        EVP_PKEY_CTX_free(ctx);
        free(*sig);
        return 0;
    }
    // All is good
    EVP_PKEY_CTX_free( ctx );     // remember to do this if any failure is encountered above

    return 1;
}

//-----------------------------------------------------------------------------
// Verify that the provided signature in 'sig' when decrypted using 'pubKey'
// matches the data in 'data'
// Returns 1 if they match, 0 otherwise

int pubKeyVerify( uint8_t *sig , size_t sigLen , EVP_PKEY  *pubKey
           , uint8_t *data , size_t dataLen )
{
    // Guard against incoming NULL pointers
    if ( !sig ||  !pubKey  ||  !data  )
    {
        printf(  "\n******* pubKeyVerify received some NULL pointers\n" );
        return 0 ;
    }

    // Create and Initialize a context for RSA public-key signature verification
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pubKey, NULL);
    if (!ctx) 
        return 0;

    // Initialize the verify operation
    if (EVP_PKEY_verify_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    // Set RSA padding
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING);

    // Verify the signature vs the incoming data using this context
    int decision = EVP_PKEY_verify(ctx, sig, sigLen, data, dataLen);

    // Free any dynamically-allocated objects
    EVP_PKEY_CTX_free(ctx);

    return decision;
}

//-----------------------------------------------------------------------------


size_t fileDigest( int fd_in , int fd_out , uint8_t *digest )
// Read all the incoming data stream from the 'fd_in' file descriptor
// Apply the HASH_ALGORITHM() to compute the hash value of this incoming data into the array 'digest'
// If the file descriptor 'fd_out' is > 0, also write a copy of the incoming data stream file to 'fd_out'
// Returns actual size in bytes of the computed digest
{
    EVP_MD_CTX *mdCtx ;
    size_t nBytes ;
    unsigned int  mdLen ;
    uint8_t buffer[4096]; // Buffer for reading chunks of data

    // Use EVP_MD_CTX_new() to create new hash context
    mdCtx = EVP_MD_CTX_new();
    if (!mdCtx) 
        return 0;

    // Initialize the context using EVP_DigestInit() so that it deploys
    // the HASH_ALGORITHM() hashing function
    EVP_DigestInit(mdCtx, HASH_ALGORITHM());

    while ( 1 )   // Loop until end-of input file
    {
        // Read a chunk of input from fd_in. Exit the loop when End-of-File is reached
        nBytes = read(fd_in, buffer, sizeof(buffer));
        if (nBytes <= 0) {
            break; // End of file or error
        }

        // EVP_DigestUpdate() with the data we just read
        EVP_DigestUpdate(mdCtx, buffer, nBytes);

        // if ( fd_out > 0 ) send the above chunk of data to fd_out
        if (fd_out > 0) {
            write(fd_out, buffer, nBytes);
        }
    }

    // EVP_DigestFinal() - finalize the digest calculation
    EVP_DigestFinal(mdCtx, digest, &mdLen);

    // EVP_MD_CTX_free() - clean up the context
    EVP_MD_CTX_free(mdCtx);

    return mdLen ;
}
