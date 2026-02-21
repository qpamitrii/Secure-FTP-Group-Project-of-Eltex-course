#ifndef FTP_SERVER_H
#define FTP_SERVER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <sys/socket.h>
#include <limits.h>
#include <signal.h>
#include <errno.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netdb.h>
#include <semaphore.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>

#define SALT_LEN 16
#define HASH_LEN 32
#define PASS_LEN SALT_LEN+HASH_LEN
#define ENCODED_LEN 64
#define ITERATIONS 100000

#define CONFIG_FILE "src/conf/users.conf"
#define SERVER_FILE "src/conf/server.conf"
#define CMD_BUFFER 1024
#define RESP_BUFFER 4096
#define BUF_LEN 256

#define USERNAME_LEN 33
#define PASSWORD_LEN 65

typedef enum 
{
    ROLE_USER = 0,
    ROLE_UPLOADER = 1,
    ROLE_ADMIN = 2
} UserRole;

typedef struct Server
{
    int port;
    int max_users;
    char log_level[BUF_LEN];
    char root_directory[BUF_LEN];
} Server;

typedef struct 
{
    char username[USERNAME_LEN];
    char password[PASSWORD_LEN];
    
    // Флаги прав доступа
    int is_admin;       // 1 - админ, 0 - обычный юзер
    int can_download;   // 1 - имеет право скачивать (GET)
    int can_upload;     // 1 - имеет право загружать (PUT)

    char root_path[PATH_MAX];
    char file_mask[PASSWORD_LEN];

    long long max_file_size;
    int speed_limit_kb;
    int max_connections;
    int current_connections;
} User;

//Структура контекста: данные о клиенте
typedef struct 
{
    int socket;
    struct sockaddr_in address;
    int id;
    SSL* ssl;
} ClientContext;

typedef enum {
    LOG_LOGIN_SUCCESS,
    LOG_LOGIN_FAIL,
    LOG_DOWNLOAD,
    LOG_UPLOAD,
    LOG_SERVER_ERROR
} LogType;


extern Server server_conf;
extern User *users_db;
extern int users_count;
extern pthread_rwlock_t db_lock;
extern int global_client_id;

#endif