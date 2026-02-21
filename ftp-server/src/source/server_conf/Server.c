#include "Server.h"
#include "CheckConf.h"
#include "Logger.h"

Server server_conf;
pthread_rwlock_t sv_lock = PTHREAD_RWLOCK_INITIALIZER;
void Error_In_Conf(FILE* fp, char* old_line);

//заполнение структуры Server из файла server.conf
void Load_Server(void)
{
    char old_line[BUF_LEN * 2 * 4];
    sprintf(old_line, "%d\n%d\n%s\n%s", 
            server_conf.port, server_conf.max_users, server_conf.log_level, server_conf.root_directory);
    
    FILE* fp = fopen(SERVER_FILE, "r");
    if (fp == NULL)    {
        perror("server.conf load failed");
        Log_Event(LOG_SERVER_ERROR, "server.conf load failed");
        return;
    } 

    pthread_rwlock_wrlock(&sv_lock);
    
    char line[BUF_LEN * 2];
    int line_num = 0;

    while (fgets(line, sizeof(line), fp))    {
        line[strcspn(line, "\n")] = 0;
        line_num++;

        // Каждая новая строка файла - поле структуры
        switch (line_num)    {
            case 1:
                if (Check_Port(line) == 1)    {
                    Error_In_Conf(fp, old_line);
                    return;
                }
                server_conf.port = atoi(line);
                break;
            case 2:
                if (Check_Max_Users(line) == 1)    {
                    Error_In_Conf(fp, old_line);
                    return;
                }
                server_conf.max_users = atoi(line);
                break;
            case 3:
                if (Check_Log_Level(line) == 1)    {
                    Error_In_Conf(fp, old_line);
                    return;
                }
                strncpy(server_conf.log_level, line, sizeof(server_conf.log_level));
                break;
            case 4:
                if (Check_Root_Directory(line) == 1)    {
                    Error_In_Conf(fp, old_line);
                    return;
                }
                strncpy(server_conf.root_directory, line, sizeof(server_conf.root_directory));
                break;
        }
    }

    if (line_num != 4)    {
        Error_In_Conf(fp, old_line);
        return;
    }

    pthread_rwlock_unlock(&sv_lock);
    fclose(fp);
    printf("[System] loaded server.conf.\n");
}

//поток, который следит за изменениями файла
void *Config_Server_Thread(void *arg) 
{
    (void)arg;
    struct stat st;
    time_t last_mtime = 0;

    if (stat(SERVER_FILE, &st) == 0)    { //текущее время изменения
        last_mtime = st.st_mtime;
    }

    printf("[System] Config monitor server.conf started...\n");

    while (1)    {
        sleep(2); //каждые 2 секунды

        if (stat(SERVER_FILE, &st) == 0)    {
            if (st.st_mtime > last_mtime)    {
                printf("[System] Detected change in %s. Reloading...\n", SERVER_FILE);
                last_mtime = st.st_mtime;
                
                usleep(100000); 
                Load_Server();
            }
        }
    }
    return NULL;
}

void Error_In_Conf(FILE* fp, char* old_line)
{
    Log_Event(LOG_SERVER_ERROR, "[System] incorrect data in server.conf!");
    printf("[System] incorrect data in server.conf!\n");
    printf("[System] restoring server.conf to it`s original state...\n");
    fclose(fp);
    Return_Conf(old_line, SERVER_FILE);
}