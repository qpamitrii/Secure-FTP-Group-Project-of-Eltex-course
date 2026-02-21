#include "LsServer.h"

//вывод списка текущих клиентов
//ввести на сервере: list
void *List_Users_On_Server(void *arg)
{
    (void)arg;
    char command[64];
    
    printf("\n[Admin Console] Type 'list' to see connected users.\n");

    while (1)    {
        if (fgets(command, sizeof(command), stdin))    { //Читаем ввод на сервере
            command[strcspn(command, "\n")] = 0;

            if (strcmp(command, "list") == 0)    {
                pthread_rwlock_rdlock(&db_lock);
                printf("\n--- Connected Users ---\n");
                int active_count = 0;
                for (int i = 0; i < users_count; i++) {
                    if (users_db[i].current_connections > 0)    {
                        printf("- %s (Active sessions: %d)\n", 
                               users_db[i].username, 
                               users_db[i].current_connections);
                        active_count++;
                    }
                }
                if (active_count == 0) printf("No active authenticated users.\n");
                printf("-----------------------\n\n");
                pthread_rwlock_unlock(&db_lock);
            } 
            else if (strcmp(command, "help") == 0)    {
                printf("Available commands: list, help\n");
            }
        }
    }
    return NULL;
}