#include "Users.h"
#include "CheckConf.h"
#include "Logger.h"

User *users_db;
int users_count = 0;
pthread_rwlock_t db_lock = PTHREAD_RWLOCK_INITIALIZER;

//функция получения прав из строки user.conf для одного клиента 
void Parse_Permissions(User *u, char *perm_str) 
{
    u->can_download = 0;
    u->can_upload = 0;

    if (u->is_admin)    {
        u->can_download = 1;
        u->can_upload = 1;
        return;
    }

    if (strchr(perm_str, 'r'))    {
        u->can_download = 1;
    }

    if (strchr(perm_str, 'w'))    {
        u->can_upload = 1;
    }
}

//заполнение структуры User из файла users.conf
void Load_Users(void) 
{
    //сохраняем предыдущую версию файла
    int buffer_size = BUF_LEN * 2 * server_conf.max_users;
    char* old_line = malloc(buffer_size);
    int position = 0; 

    if (users_count != 0)    {
        for (int i = 0; i < users_count; i++)    {
            const char *role_perms;
            if (users_db[i].is_admin == 1)    {
                role_perms = "admin:rw";
            } else    {
                role_perms = "user:r";
            }
            
            //формируем строку во временном буфере
            char temp_line[BUF_LEN * 2];
            int len = snprintf(temp_line, sizeof(temp_line),
                            "%s:%s:%s:%s:%s:%lld:%d:%d\n",
                            users_db[i].username,
                            users_db[i].password,
                            role_perms,
                            users_db[i].root_path,
                            users_db[i].file_mask,
                            users_db[i].max_file_size,
                            users_db[i].speed_limit_kb,
                            users_db[i].max_connections);
            
            //проверка не переполнен ли основной буфер
            if (position + len + 1 >= buffer_size)    {
                int new_size = buffer_size * 2;
                char* new_buffer = realloc(old_line, new_size);
                if (!new_buffer) {
                    printf("Error: Failed to reallocate buffer\n");
                    break;
                }
                old_line = new_buffer;
                buffer_size = new_size;
            } 

            //копирование в основной буфер
            strcpy(old_line + position, temp_line);
            position += len;
        }
    }

    FILE *fp = fopen(CONFIG_FILE, "r");
    if (!fp)    {
        perror("users.conf load failed");
        Log_Event(LOG_SERVER_ERROR, "users.conf load failed");
        return;
    }

    pthread_rwlock_wrlock(&db_lock);

    char line[BUF_LEN * 2];
    users_count = 0;

    //обнуление всех структур
    int max_users = server_conf.max_users;
    for (int i = 0; i < max_users; i++)    {
        memset(&users_db[i], 0, sizeof(User));
    }

    while (fgets(line, sizeof(line), fp) && users_count < server_conf.max_users)    {
        if (line[0] == '#' || strlen(line) < 5)    { //пропускаем лишнее
            continue;
        }

        line[strcspn(line, "\n")] = 0;

        //поля конфига
        char *login = strtok(line, ":");
        char *pass = strtok(NULL, ":");
        char *role_str = strtok(NULL, ":");
        char *perm_str = strtok(NULL, ":");
        char *root = strtok(NULL, ":");
        char *mask = strtok(NULL, ":");
        char *size_s = strtok(NULL, ":");
        char *speed_s = strtok(NULL, ":");
        char *conn_s = strtok(NULL, ":");

        if (login && pass && role_str && perm_str && root && 
            mask && size_s && speed_s && conn_s)    {
            int error = Check_Logins(login) + Check_Passwords(pass) + 
                Check_Permissions(role_str, perm_str) + Check_Root_Directory(root) + 
                Check_File_Mask(mask) + Check_Limits(size_s) + Check_Limits(speed_s) + 
                Check_Limits(conn_s);
            
            if (error != 0)    {
                Log_Event(LOG_SERVER_ERROR, "incorrect data in users.conf!");
                printf("[System] incorrect data in users.conf!\n");
                printf("[System] restoring users.conf to it`s original state...\n");
                fclose(fp);
                Return_Conf(old_line, CONFIG_FILE);
                free(old_line);
                return;
            }
            
            User *u = &users_db[users_count];

            strncpy(u->username, login, USERNAME_LEN - 1);
            u->username[USERNAME_LEN] = '\0';
            strncpy(u->password, pass, PASSWORD_LEN - 1);
            u->password[PASSWORD_LEN] = '\0';
            
            if (realpath(root, u->root_path) == NULL)    { //поиск папки, преобразование в абсолютный путь, NULL - не найден
                printf("\n\n[Warning] User %s root path '%s' not found on disk!\n\n\n", login, root);
                strncpy(u->root_path, root, PATH_MAX - 1);
                u->root_path[PATH_MAX] = '\0';
            }

            strncpy(u->file_mask, mask, PASSWORD_LEN - 1);
            u->file_mask[PASSWORD_LEN] = '\0';

            if (strcmp(role_str, "admin") == 0)    {
                u->is_admin = 1;
            } else    {
                u->is_admin = 0;
            }

            Parse_Permissions(u, perm_str);

            u->max_file_size = atoll(size_s) * 1024 * 1024;
            u->speed_limit_kb = atoi(speed_s) * 1024;
            u->max_connections = atoi(conn_s);
            u->current_connections = 0;

            users_count++;
        } else    {
            Log_Event(LOG_SERVER_ERROR, "incorrect data in users.conf!");
            printf("[System] incorrect data in users.conf!\n");
            printf("[System] restoring users.conf to it`s original state...\n");
            fclose(fp);
            Return_Conf(old_line, CONFIG_FILE);
            free(old_line);
            return;
        }
    }

    pthread_rwlock_unlock(&db_lock);
    fclose(fp);
    free(old_line);
    printf("[System] config reloaded. loaded %d users.\n", users_count);
}

//поток, который следит за изменениями файла
void *Config_Monitor_Thread(void *arg) 
{
    (void)arg;
    struct stat st;
    time_t last_mtime = 0;

    if (stat(CONFIG_FILE, &st) == 0)    { //текущее время изменения
        last_mtime = st.st_mtime;
    }

    printf("[System] Config monitor users.conf started...\n");

    while (1)    {
        sleep(2); //каждые 2 секунды

        if (stat(CONFIG_FILE, &st) == 0)    {
            if (st.st_mtime > last_mtime)    {
                printf("[System] Detected change in %s. Reloading...\n", CONFIG_FILE);
                last_mtime = st.st_mtime;
                
                usleep(100000); 
                Load_Users();
            }
        }
    }
    return NULL;
}

//инициализация динамического массива пользователей
int Init_Users_DB() 
{
    users_db = (User *)malloc(server_conf.max_users * sizeof(User));

    if (!users_db)    {
        perror("Memory allocation error for User");
        Log_Event(LOG_SERVER_ERROR, "Memory allocation error for User");
        return -1; 
    }
    
    for (int i = 0; i < server_conf.max_users; i++)    {
        memset(&users_db[i], 0, sizeof(User));
    }
    
    return 0;
}

//освобождение памяти
void Free_Users_DB(void) 
{
    if (users_db)    {
        free(users_db); 
        users_db = NULL;
        users_count = 0;
    }
}