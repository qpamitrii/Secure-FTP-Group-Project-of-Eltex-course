#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <stdio.h>
#include <openssl/ssl.h>

typedef enum {
    CMD_CONNECT = 1,
    CMD_AUTH = 2,
    CMD_GET  = 3,
    CMD_PUT = 4,
    CMD_ADMIN = 5,
    CMD_ROLE = 6,
    CMD_LIST = 7,
    CMD_HELP = 8,
    CMD_QUIT = 9
} CommandType;

typedef enum {
    ST_OK     = 0,
    ST_ERROR  = 1,
    ST_DENIED = 2
} StatusType;

#pragma pack(push, 1)
typedef struct {
    uint16_t type;
    uint32_t length;
    uint16_t status;
    uint32_t crc32;
} ProtoHeader;
#pragma pack(pop)

uint32_t CRC32(const unsigned char *buf, size_t len);
uint32_t Calc_File_CRC32(FILE *fp);
int Send_Packet(SSL* ssl, uint16_t type, uint16_t status, const void *payload, uint32_t length);
int Recv_Packet(SSL* ssl, ProtoHeader *hdr, void **payload);

#endif