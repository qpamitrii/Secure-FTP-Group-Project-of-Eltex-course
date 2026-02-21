#include "Role.h"
#include "Logger.h"

const char *SEM_NAME = "/users_conf_sem";
static sem_t *sem = NULL;

//разблокировка семафора (если вдруг программа закончится аварийно)
int Unlock_Semaphore() 
{
    int value;
    
    //попытка открыть существующий семафор
    sem = sem_open(SEM_NAME, 0);
    if (sem == SEM_FAILED)    {
        if (errno == ENOENT)    {
            return 1;
        }
        perror("sem_open failed");
        Log_Event(LOG_SERVER_ERROR, "sem_open failed");
        return 1;
    }
    
    //получение текущего значения
    if (sem_getvalue(sem, &value) == -1)    {
        perror("sem_getvalue failed");
        Log_Event(LOG_SERVER_ERROR, "sem_getvalue failed");
        sem_close(sem);
        return 1;
    }
    
    //разблокирование семафора
    if (value == 0)    {
        if (sem_post(sem) == -1)    {
            perror("sem_post failed");
            Log_Event(LOG_SERVER_ERROR, "sem_post failed");
            sem_close(sem);
            return 1;
        }
    } 

    sem_close(sem);
    return 0;
}

//инициализация семафора
int Init_Semaphore() 
{
    sem = sem_open(SEM_NAME, 0);

    if (sem == SEM_FAILED)    {
        if (errno == ENOENT)    {
            //если семафора нет - создаем
            sem = sem_open(SEM_NAME, O_CREAT | O_EXCL, 0644, 1);
            if (sem == SEM_FAILED)    {
                perror("Error creating semaphore");
                Log_Event(LOG_SERVER_ERROR, "Error creating semaphore");
                return 1;
            }
        } else    {
            perror("Error opening semaphore");
            Log_Event(LOG_SERVER_ERROR, "Error opening semaphore");
            return 1;
        }
    } 

    return 0;
}

//информация заблокирован ли семафор
int Wait_Semaphore(SSL* ssl)
{
    int sem_value; //значение семафора
    char message[RESP_BUFFER]; //сообщение от сервера
    char* answer; //ответ пользователя

    //узнаём значение семафора
    if (sem_getvalue(sem, &sem_value) == -1)    {
        perror("Error in sem_getvalue");
        Log_Event(LOG_SERVER_ERROR, "Error in sem_getvalue");
        return 1;
    }

    //проверка заблокирован или нет
    if (sem_value <= 0)    {
        strncpy(message, "The file is currently being edited by another user. Please wait for the file to be released\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }

        strncpy(message, "The file is busy. Enter '1' to wait, '2' to cancel: ", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }

        ProtoHeader hdr;
        void* binary_answer = NULL;
        //выход из функции, если пользователь не хочет ждать очереди
        if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return 1;
        answer = malloc(hdr.length + 1);
        memcpy(answer, binary_answer, hdr.length);
        answer[hdr.length] = '\0';
        answer[strcspn(answer, "\r\n")] = '\0';
        Trim_Spaces(answer);
        if (atoi(answer) == 2)    {
            return 1;
        }

        free(answer);
        free(binary_answer);

        strncpy(message, "Waiting for file to become available...\n", sizeof(message));
        if (Send_Packet(ssl, CMD_ADMIN, ST_OK, message, strlen(message)) == -1)    {
            perror("Sending error");
            return 1; 
        }
    }

    return 0;
}

//закрытие семафора
void Cleanup_Semaphore() 
{
    if (sem != NULL)    {
        sem_post(sem);
        sem_close(sem);
        sem_unlink(SEM_NAME);
        sem = NULL;
    }
}

//меню с выбором функций для работы с ролями
void Menu_Role(int client_id, SSL* ssl)
{
    int choice; //выбор
    char message[BUF_LEN]; //сообщение пользователю
    char* answer; //ответ пользователя

    //инициализация семафора
    if (Init_Semaphore() != 0)    {
        perror("Error: can not initialize synchronization");
        Log_Event(LOG_SERVER_ERROR, "Error: can not initialize synchronization");
        return;
    }

    //сборка длинного сообщения
    strncpy(message, "There are the following admin functions:\n", sizeof(message));
    strcat(message, "1. Print users.conf\n"); 
    strcat(message, "2. Change the permission of users\n"); 
    strcat(message, "3. Add a new user to the server\n"); 
    strcat(message, "4. Delete a user from the server\n"); 
    strcat(message, "Select your choice: "); 

    if (Send_Packet(ssl, CMD_ADMIN, ST_OK, message, strlen(message)) == -1) return;

    //ответ пользователя
    ProtoHeader hdr;
    void* binary_answer = NULL;
    if (Recv_Packet(ssl, &hdr, &binary_answer) == -1) return;
    answer = malloc(hdr.length + 1);
    memcpy(answer, binary_answer, hdr.length);
    answer[hdr.length] = '\0';
    answer[strcspn(answer, "\r\n")] = '\0';
    Trim_Spaces(answer);
    choice = atoi(answer);

    free(answer);
    free(binary_answer);

    switch (choice)    {
        case 1:
            //вывод файла users.conf
            Print_Users_Conf(ssl);
            printf("[Client #%d] print users.conf\n", client_id);
            break;
        case 2:
            //изменение разрешений пользователя
            if (Wait_Semaphore(ssl) == 1) return;
            sem_wait(sem); 
            Change_Permission(ssl);
            sem_post(sem);
            printf("[Client #%d] change permission in users.conf\n", client_id);
            break;
        case 3:
            //добавление нового пользователя в users.conf
            if (Wait_Semaphore(ssl) == 1) return;
            sem_wait(sem);
            Add_Users_Conf(ssl);
            sem_post(sem);
            printf("[Client #%d] add new user in users.conf\n", client_id);
            break;
        case 4:
            //удаление пользователя из users.conf
            if (Wait_Semaphore(ssl) == 1) return;
            sem_wait(sem);
            Del_Users_Conf(ssl);
            sem_post(sem);
            printf("[Client #%d] delete user from users.conf\n", client_id);
            break;
        default:
            //некорректный ввод
            strncpy(message, "Unknown command\n", sizeof(message));
            if (Send_Packet(ssl, CMD_ADMIN, ST_DENIED, message, strlen(message)) == -1)    {
                perror("Sending error");
                return; 
            }
            break;
    }
}