#include "HandlerClient.h"
#include "Vfs.h"
#include "Logger.h"
#include "ServerTLS.h"
#include <dirent.h>
#include <fnmatch.h>
#include <sys/time.h>

int Handle_AUTH(SSL* ssl, char *args, User *out_user, int *out_index, int client_id, char *out_client_name);
void Handle_GET(SSL* ssl, User *current_user, char *filename, int client_id, char *client_name);
void Handle_PUT(SSL* ssl, User *current_user, char *requested_name, int client_id);
void Handle_LIST(SSL* ssl, User *current_user, int client_id);


//ОБРАБОТКА КЛИЕНТА
void *Handle_Client(void *arg) 
{   
    ClientContext *ctx = (ClientContext *)arg;
    int sock = ctx->socket;
    int client_id = ctx->id;
    SSL* ssl = ctx->ssl;
    char client_ip[INET_ADDRSTRLEN];



    //преобразуем IP в строку
    inet_ntop(AF_INET, &(ctx->address.sin_addr), client_ip, INET_ADDRSTRLEN);
    free(ctx); //освобождаем структуру, так как данные скопировали

    char response[RESP_BUFFER];
    int read_size;

    int is_authenticated = 0;
    int user_index = -1; //индекс пользователя в базе (-1 = не найден)
    User current_user;   //лок. копия данных пользователя

    char client_name[64] = "Guest"; // имя по умолчанию для логов
    
    snprintf(response, sizeof(response), "220 secure ftp server ready. Please login: AUTH <user> <pass>\n");
    if (Send_Packet(ssl,CMD_CONNECT, ST_OK, response, strlen(response)) < 0)    {
        fprintf(stderr, "Sending error\n");
    }

    while (1)    {

        ProtoHeader hdr;
        void* payload = NULL;

        if (Recv_Packet(ssl, &hdr, &payload) < 0) {
            free(payload);
            break; // клиент закрыл соединение или ошибка
        }
        
        read_size = hdr.length;

        //HOT RELOAD.  обновление, если изменён конфиг users.conf
        if (is_authenticated)    {
            int found_again = 0;
            
            pthread_rwlock_rdlock(&db_lock);
            
            // Ищем пользователя по имени заново, так как индексы могли сместиться
            for (int i = 0; i < users_count; i++) {
                if (strcmp(users_db[i].username, client_name) == 0) {
                    // !!! КЛЮЧЕВОЙ МОМЕНТ: Обновляем локальную копию прав !!!
                    current_user = users_db[i]; 
                    
                    // Обновляем индекс на случай, если порядок в файле изменился
                    user_index = i; 
                    found_again = 1;
                    break;
                }
            }

            pthread_rwlock_unlock(&db_lock);
            
            if (!found_again)    {
                is_authenticated = 0; //пользователя удалили из конфига, пока он был онлайн
                snprintf(response, sizeof(response), "421 User deleted by admin. Closing.\n");
                Send_Packet(ssl, CMD_CONNECT, ST_ERROR, response, strlen(response));
                break;
            }
        } 

        // Безопасное логирование - не выводим бинарные данные для PUT
        if (hdr.type == CMD_PUT && hdr.length > 0 && payload) {
            // Для PUT выводим только команду, не данные
            printf("[Client #%d (%s) - %s] Sent: PUT command\n", client_id, client_ip, client_name);
        } else if (payload && hdr.length > 0) {
            // Для текстовых команд выводим содержимое (ограничиваем до 256 символов)
            char safe_log[257];
            size_t log_len = hdr.length < 256 ? hdr.length : 256;
            memcpy(safe_log, payload, log_len);
            safe_log[log_len] = '\0';
            printf("[Client #%d (%s) - %s] Sent: %s\n", client_id, client_ip, client_name, safe_log);
        } else {
            printf("[Client #%d (%s) - %s] Sent: (null)\n", client_id, client_ip, client_name);
        }


        if (!is_authenticated)    {

            
            if (hdr.type == CMD_AUTH)    {
                
                if (Handle_AUTH(ssl, (char*)payload, &current_user, &user_index, client_id, client_name))    {
                    is_authenticated = 1;
                }
            } else    {
                snprintf(response, sizeof(response), "530 Please login first\n");
                Send_Packet(ssl, CMD_AUTH, ST_DENIED, response, strlen(response));
            }
        }   //---------------- функции, после авторизации -------------------
        else    {
            if (hdr.type == CMD_GET)    {
                Handle_GET(ssl, &current_user, payload, client_id, client_name);
            }
            else if (hdr.type == CMD_PUT)    {
                int status = ST_OK;
                if (current_user.can_upload)    {
                    snprintf(response, sizeof(response), "200 ready to upload\n");
                    Log_Event(LOG_UPLOAD, "200 ready to upload");
                    Send_Packet(ssl, CMD_PUT, status, response, strlen(response));
                    
                    // payload содержит имя файла для сохранения (без пути)
                    Handle_PUT(ssl, &current_user, (char*)payload, client_id);
                } else    {
                    snprintf(response, sizeof(response), "403 access denied: upload permission required\n");
                    Log_Event(LOG_UPLOAD, "403 access denied: upload permission required");
                    status = ST_DENIED;
                    Send_Packet(ssl, CMD_PUT, status, response, strlen(response));
                }
            }
            else if (hdr.type == CMD_ADMIN)    {
                int status = ST_OK;
                if (current_user.is_admin)    {
                    Menu_Role(client_id, ssl);
                    snprintf(response, sizeof(response), "200 you have logged out of admin mode\n");
                } else    {
                    snprintf(response, sizeof(response), "403 access denied: admin rights required\n");
                    status = ST_DENIED;
                }
                Send_Packet(ssl, CMD_ADMIN, status, response, strlen(response));
            }
            else if (hdr.type == CMD_ROLE)    {
                Print_Role(&current_user, ssl);
                printf("[Client #%d] decided to find out about his role\n", client_id);
            }
            else if (hdr.type == CMD_LIST)    {
                Handle_LIST(ssl, &current_user, client_id);
            }
            else if (hdr.type == CMD_HELP)    {
                printf("[Client #%d] called for help\n", client_id);
                char* help_msg = "Using the server, you can:\n- find out the list of available files\n- download and upload available files\n- display your role\n";
                char* admin_help_msg = "The admin can also:\n-add users\n-remove users\n-change user permissions\n";
                if (current_user.is_admin)    {
                    snprintf(response, sizeof(response), "%s%s", help_msg, admin_help_msg);
                    Send_Packet(ssl, CMD_HELP, ST_OK, response, strlen(response));
                } else    {
                    Send_Packet(ssl, CMD_HELP, ST_OK, help_msg, strlen(help_msg));
                }

            }
            else    {
                snprintf(response, sizeof(response), "500 unknown command\n");
                Send_Packet(ssl, 0, ST_ERROR, response, strlen(response));
            }
            
        }  
        free(payload);  
    }

    if (read_size == 0)    {
        printf("[Client #%d (%s) - %s] Disconnected\n", client_id, client_ip, client_name);
    } else if (read_size == -1)    {
        perror("recv failed");
        Log_Event(LOG_SERVER_ERROR, "recv failed");
    }

    if (is_authenticated && user_index != -1)    {
        pthread_rwlock_wrlock(&db_lock);
        users_db[user_index].current_connections--;
        pthread_rwlock_unlock(&db_lock);
    }

    Server_TLS_Shutdown(ssl);
    close(sock);
    return 0;
}

//ниже функции, используемые в handle_сlient

//функция возвращает 1, если авторизация успешна, иначе 0
int Handle_AUTH(SSL* ssl, char *args, User *out_user, int *out_index, int client_id, char *out_client_name) 
{
    char u_name[32], u_pass[32];
    char response[RESP_BUFFER];

    //используем args (это buffer + 5)
    if (sscanf(args, "%s %s", u_name, u_pass) == 2)    {
        int found = 0;
        int temp_index = -1;
        User temp_user;

        pthread_rwlock_rdlock(&db_lock);
        for (int i = 0; i < users_count; i++)    {
            if (Check_Login(u_name) != 0)    {
                continue;
            }

            //расшифровка пароля из файла
            unsigned char salt[SALT_LEN], expected_hash[HASH_LEN];
            unsigned char binary_password[PASS_LEN];
            if (Base64_Decode(users_db[i].password, binary_password) == -1)    {
                perror("Failed to Base64_Decode");
                Log_Event(LOG_SERVER_ERROR, "Failed to Base64_Decode");
                pthread_rwlock_unlock(&db_lock);
                return 0;
            }
            if (Parse_Password((const char*)binary_password, salt, expected_hash) == -1)    {
                perror("Failed to Parse_Password");
                Log_Event(LOG_SERVER_ERROR, "Failed to Parse_Password");
                pthread_rwlock_unlock(&db_lock);
                return 0;
            }

            if (Check_Password(u_pass, salt, expected_hash) == 1)    {                
                if (users_db[i].max_connections > 0 && 
                    users_db[i].current_connections >= users_db[i].max_connections)    {
                    found = -1; //limit exceeded
                } else    {
                    temp_index = i;
                    temp_user = users_db[i];
                    found = 1;
                }
                break;
            }
        }
        pthread_rwlock_unlock(&db_lock);

        if (found == 1)    {
            pthread_rwlock_wrlock(&db_lock);
            users_db[temp_index].current_connections++;
            pthread_rwlock_unlock(&db_lock);

            //записываем данные по указателям
            *out_user = temp_user;
            *out_index = temp_index;
            
            //обновляем имя для логов
            strncpy(out_client_name, temp_user.username, 63);
            
            Log_Event(LOG_LOGIN_SUCCESS, "[Client #%d] Login successful as '%s'", client_id, out_client_name);
            printf("[Client #%d] Login successful as '%s'\n", client_id, out_client_name);
            snprintf(response, sizeof(response), "230 Login successful. Rights: %s%s\n", 
                    temp_user.can_download ? "r" : "-",
                    temp_user.can_upload ? "w" : "-");
            Send_Packet(ssl, CMD_AUTH, ST_OK, response, strlen(response));
            return 1; //успех

        } else if (found == -1)    {
            Log_Event(LOG_LOGIN_FAIL, "[Client #%d] Connection limit exceeded to '%s'", client_id, u_name);
            printf("[Client #%d] Connection limit exceeded to '%s'\n", client_id, u_name);
            snprintf(response, sizeof(response), "421 Too many connections for this user\n");                   
            Send_Packet(ssl, CMD_AUTH, ST_DENIED, response, strlen(response));
            *out_index = -2; //специальный код для разрыва соединения
            return 0;

        } else    {
            Log_Event(LOG_LOGIN_FAIL, "[Client #%d] Failed login attempt to '%s'", client_id, "Guest");
            printf("[Client #%d] Failed login attempt to '%s'\n", client_id, "Guest");
            snprintf(response, sizeof(response), "430 Invalid credentials. Closing connection.\n");
            Send_Packet(ssl, CMD_AUTH, ST_DENIED, response, strlen(response));
            *out_index = -2; //специальный код для разрыва
            return 0;
        }
    } else    {
        snprintf(response, sizeof(response), "500 Syntax error\n");
        Send_Packet(ssl, CMD_AUTH, ST_ERROR, response, strlen(response));
        return 0;
    }
}


void Handle_GET(SSL* ssl, User *current_user, char *filename, int client_id, char *client_name) 
{
    char response[RESP_BUFFER];
    char safe_path[PATH_MAX];

    if (!current_user->can_download)    {
        snprintf(response, sizeof(response), "403 Denied\n");
        Send_Packet(ssl, CMD_GET, ST_DENIED, response, strlen(response));
        return;
    }
    int status = ST_OK;
    if (Resolve_Vfs_Path(current_user->root_path, filename, safe_path))    {
        
         if (access(safe_path, F_OK) != -1)    {
            Log_Event(LOG_DOWNLOAD, "200 OK. Ready");
            snprintf(response, sizeof(response), "200 OK. Ready\n");
         } else    {
            Log_Event(LOG_DOWNLOAD, "404 Not found");
            snprintf(response, sizeof(response), "404 Not found\n");
            status = ST_ERROR;
         }
    } else    {
        Log_Event(LOG_DOWNLOAD, "[Security Alert] Client #%d - %s tried path traversal: %s", client_id, client_name, filename);
        printf("[Security Alert] Client #%d - %s tried path traversal: %s\n", client_id, client_name, filename);
        snprintf(response, sizeof(response), "404 File not found or Access Denied (VFS Check)\n");
        status = ST_DENIED;
    }
    Send_Packet(ssl, CMD_GET, status, response, strlen(response));
    
    if (status != ST_OK) {
        return;
    }
   
    FILE *fp = fopen (safe_path, "rb");
    if (!fp) 
    {
        printf("[ERROR] Client #%d: Cannot open file '%s'\n", client_id, safe_path);
        Log_Event(LOG_DOWNLOAD, "[ERROR] Client #%d: Cannot open file '%s'", client_id, safe_path);
        return;
    }
        
    if (fseek (fp, 0, SEEK_END) != 0)
    {
        fclose (fp);
        printf("[ERROR] Client #%d: Problem with file '%s'\n", client_id, safe_path);
        Log_Event(LOG_DOWNLOAD, "[ERROR] Client #%d: Problem with file '%s'", client_id, safe_path);
        return;
    }

    long size = ftell (fp);
    if (size < 0)
    {
        fclose (fp);
        printf("[ERROR] Client #%d: Problem with size '%s'\n", client_id, safe_path);
        Log_Event(LOG_DOWNLOAD, "[ERROR] Client #%d: Problem with size '%s'", client_id, safe_path);
        return;
    }

    uint32_t ulen = (uint32_t) size;

    //ограничение на скорость загрузки: загрузка файла частями, 
    //при превышении скорости загрузки - пауза, чтобы сервер не был нагружен одной задачей (если файл большой)
    uint32_t file_crc = Calc_File_CRC32(fp);
    rewind(fp);

    ProtoHeader hdr;
    hdr.type   = htons(CMD_GET);
    hdr.status = htons(ST_OK);
    hdr.length = htonl(ulen);
    hdr.crc32  = htonl(file_crc);

    if (SSL_write(ssl, &hdr, sizeof(hdr)) != sizeof(hdr)) {
        fclose(fp);
        return;
    }

    unsigned char buffer[4096];
    size_t bytes_read;


    struct timeval start_time, current_time;
    gettimeofday(&start_time, NULL);
    long long total_sent_bytes = 0;


struct timespec start, end;
clock_gettime(CLOCK_MONOTONIC, &start);




    while ((bytes_read = fread(buffer, 1, sizeof(buffer), fp)) > 0) {
        
        int sent = SSL_write(ssl, buffer, bytes_read);
        if (sent <= 0) {
            printf("[ERROR] Client #%d: Connection fault during download file '%s'\n", client_id, safe_path);
            break;
        }
        total_sent_bytes += sent;

        if (current_user->speed_limit_kb > 0) {
            
            gettimeofday(&current_time, NULL);
            
            long long elapsed_us = (current_time.tv_sec - start_time.tv_sec) * 1000000LL + 
                                   (current_time.tv_usec - start_time.tv_usec);
            
            //(Байты * 1000000) / (КБ в сек)
            long long expected_us = (total_sent_bytes * 1000000LL) / ((long long)current_user->speed_limit_kb);

            if (elapsed_us < expected_us) {
                usleep(expected_us - elapsed_us);
            }
        }
    }





clock_gettime(CLOCK_MONOTONIC, &end);

double time_taken = (end.tv_sec - start.tv_sec) + 
                    (end.tv_nsec - start.tv_nsec) / 1e9;

printf("[Client] Download finished in %.2f seconds.\n", time_taken);






    if (ferror(fp)) {
        printf("[ERROR] Client #%d: Disk read error processing '%s'\n", client_id, safe_path);
        Log_Event(LOG_DOWNLOAD, "[ERROR] Disk read error: %s", safe_path);
    }

    fclose(fp);
}

static int build_path_in_user_root(const char *user_root, const char *filename,
                                  char *out_path, size_t out_len)
{
    char root_real[PATH_MAX];

    if (!realpath(user_root, root_real))
        return -1;

    const char *bn = strrchr(filename, '/');
    if (!bn) bn = strrchr(filename, '\\');
    bn = (bn) ? bn + 1 : filename;

    if (!*bn) return -1;

    if (snprintf(out_path, out_len, "%s/%s", root_real, bn) >= (int)out_len)
        return -1;

    return 0;
}

void Handle_PUT(SSL* ssl, User *current_user, char *requested_name, int client_id)
{
    ProtoHeader hdr;
    void *payload = NULL;

    if (Recv_Packet(ssl, &hdr, &payload) < 0) {
        free(payload);
        return;
    }
    
        //ограничение на размер файла
    if (current_user->max_file_size > 0 && hdr.length > current_user->max_file_size) {
        printf("[Limit] Client #%d file too big: %d > %lld\n", client_id, hdr.length, current_user->max_file_size);
        Log_Event(LOG_UPLOAD, "File too large");
        
        Send_Packet(ssl, CMD_PUT, ST_ERROR, "File too large", 14);
        free(payload);
        return;
    }

    if (hdr.type != CMD_PUT) {
        free(payload);
        return;
    }

    uint32_t plen = hdr.length;
    if (plen == 0 || !payload) {
        Send_Packet(ssl, CMD_PUT, ST_ERROR, "Empty payload", 14);
        free(payload);
        return;
    }

    char *payload_fname = (char *)payload;
    size_t name_len = strnlen(payload_fname, plen);
    if (name_len == plen) {
        Send_Packet(ssl, CMD_PUT, ST_ERROR, "Invalid filename", 17);
        free(payload);
        return;
    }

    // сохраняем файл под именем из команды PUT
    const char *fname = requested_name;

    char save_path[PATH_MAX];
    if (build_path_in_user_root(current_user->root_path, fname,
                               save_path, sizeof(save_path)) != 0)
    {
        Send_Packet(ssl, CMD_PUT, ST_ERROR, "Bad path", 9);
        free(payload);
        return;
    }

    FILE *fp = fopen(save_path, "wb");
    if (!fp) {
        Send_Packet(ssl, CMD_PUT, ST_ERROR, "Cannot write file", 18);
        free(payload);
        return;
    }

    uint32_t data_offset = (uint32_t)(name_len + 1);
    uint32_t data_len = (plen > data_offset) ? (plen - data_offset) : 0;

    if (data_len > 0) {
        fwrite((char *)payload + data_offset, 1, data_len, fp);
    }

    fclose(fp);

    Send_Packet(ssl, CMD_PUT, ST_OK, NULL, 0);
    Log_Event(LOG_UPLOAD, "Client #%d uploaded '%s' -> %s", client_id, fname, save_path);

    free(payload);
}

void Handle_LIST(SSL* ssl, User *current_user, int client_id) 
{
    char response[RESP_BUFFER];
    DIR *directory = opendir(current_user->root_path);
    
    if (directory)    {
        size_t capacity = 1024;
        size_t current_len = 0;
        char *list_buffer = malloc(capacity);
        
        if (!list_buffer)    {
            Log_Event(LOG_SERVER_ERROR, "malloc failed");
            perror("malloc failed");
            closedir(directory);
            //заменяем break на return, так как мы в функции
            snprintf(response, sizeof(response), "451 Internal error\n");
            Send_Packet(ssl, CMD_LIST, ST_ERROR, response, strlen(response));
            return;
        }

        list_buffer[0] = '\0';
        struct dirent *dir;
        int files_found = 0;

        while ((dir = readdir(directory)) != NULL)    {
            if (strcmp(dir->d_name, ".") == 0 || strcmp(dir->d_name, "..") == 0)    {
                continue;
            }
            if (fnmatch(current_user->file_mask, dir->d_name, 0) == 0)    {
                
                size_t name_len = strlen(dir->d_name);
                size_t needed = name_len + 2; 

                if (current_len + needed >= capacity)    {
                    size_t new_capacity = capacity * 2;
                    char *new_ptr = realloc(list_buffer, new_capacity);
                    
                    if (!new_ptr)    {
                        Log_Event(LOG_SERVER_ERROR, "[Error] Memory allocation failed during LIST");
                        printf("[Error] Memory allocation failed during LIST\n");
                        free(list_buffer);
                        closedir(directory);
                        //заменяем break на return
                        return; 
                    }
                    
                    list_buffer = new_ptr;
                    capacity = new_capacity;
                }

                strcat(list_buffer, dir->d_name);
                strcat(list_buffer, "\n");
                current_len += (name_len + 1);
                files_found++;
            }
        }
        closedir(directory);

        if (list_buffer) {
            if (files_found == 0)    {
                char *empty_msg = "No files found or directory empty\n";
                Send_Packet(ssl, CMD_LIST, ST_ERROR, empty_msg, strlen(empty_msg));
            } else    {
                Send_Packet(ssl, CMD_LIST, ST_OK, list_buffer, strlen(list_buffer));
            }
            printf("[Client #%d] Listed files. Found: %d\n", client_id, files_found);
            free(list_buffer);
        }

    } else    {
        Log_Event(LOG_SERVER_ERROR, "[Error] Failed to open root dir for %s: %s", 
                current_user->username, current_user->root_path);
        printf("[Error] Failed to open root dir for %s: %s\n", 
                current_user->username, current_user->root_path);
        snprintf(response, sizeof(response), "Server error: Cannot open root directory");
        Send_Packet(ssl, CMD_LIST, ST_ERROR, response, strlen(response));
    }
}



