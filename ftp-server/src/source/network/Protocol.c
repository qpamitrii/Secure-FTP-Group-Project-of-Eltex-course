#include "Protocol.h"

static uint32_t crc_table[256];
static int crc_init = 0;



static void CRC32_Init(void)
{
    for (int i = 0; i < 256; i++)    {
        uint32_t crc = i;

        for (int j = 0; j < 8; j++)    {
            crc = crc & 1 ? (crc >> 1) ^ 0xEDB88320UL : crc >> 1;
        }
        crc_table[i] = crc;
    }
    crc_init = 1;
}

uint32_t CRC32(const unsigned char *buf, size_t len)
{
    if (!crc_init)    {
        CRC32_Init();
    }

    uint32_t crc = 0xFFFFFFFFUL;

    while (len--)    {
        crc = crc_table[(crc ^ *buf++) & 0xFF] ^ (crc >> 8);
    }

    return crc ^ 0xFFFFFFFFUL;
}

uint32_t Calc_File_CRC32(FILE *fp) 
{
    uint32_t crc = 0xFFFFFFFFUL;
    unsigned char buffer[4096];
    size_t bytes_read;

    if (!crc_init)  {
        CRC32_Init();
    }

    long start_pos = ftell(fp); 
    fseek(fp, 0, SEEK_SET);

    while ((bytes_read = fread(buffer, 1, sizeof(buffer), fp)) > 0) {
        const unsigned char *buf = buffer;
        while (bytes_read--) {
            crc = crc_table[(crc ^ *buf++) & 0xFF] ^ (crc >> 8);
        }
    }
    
    fseek(fp, start_pos, SEEK_SET); 
    return crc ^ 0xFFFFFFFFUL;
}

 //отправка данных с использованием бинарного протокола
int Send_Packet(SSL* ssl, uint16_t type, uint16_t status, const void *payload, uint32_t length)
{
    ProtoHeader hdr;

    hdr.type   = htons(type);
    hdr.length = htonl(length);
    hdr.status = htons(status);

    uint32_t crc = 0;
    if (payload && length > 0)    {
        crc = CRC32((const unsigned char *)payload, length);
    }

    hdr.crc32 = htonl(crc);
  
    if (SSL_write(ssl, &hdr, sizeof(hdr)) != sizeof(hdr))    {
        return -1;
    }
    
    size_t total_sent = 0;

    while (total_sent < length)    {
        int tmp = SSL_write(ssl, (const char*)payload + total_sent, length - total_sent);
        if (tmp <= 0)    {
            return -1;
        }
        total_sent += tmp;
    }

    return 0;
}

 //получение данных с использованием бинарного протокола
int Recv_Packet(SSL* ssl, ProtoHeader *hdr, void **payload)
{
    if (SSL_read(ssl, hdr, sizeof(*hdr)) != sizeof(*hdr))    {
        return -1;
    }

    hdr->type   = ntohs(hdr->type);
    hdr->length = ntohl(hdr->length);
    hdr->status = ntohs(hdr->status);
    hdr->crc32  = ntohl(hdr->crc32);


    if (hdr->length > 0)    {
        *payload = malloc(hdr->length + 1);
        if (!*payload)    {
            return -1;
        }

        size_t total_read = 0;
        
        while (total_read < hdr->length)    {
        int tmp = SSL_read(ssl, (char*)(*payload) + total_read, hdr->length - total_read);
        if (tmp <= 0)    {
            return -1;
        }
        total_read += tmp;
    }

        uint32_t calc_crc = CRC32((const unsigned char *)*payload, hdr->length);

        if (calc_crc != hdr->crc32)    {
            free(*payload);
            return -1; 
        }

        ((char *) (*payload))[hdr->length] = '\0';

    }    else    {
        *payload = NULL;
    }

    return 0;
}