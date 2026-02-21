#include "ChangeUsersConf.h"

void Test_Add(void)
{
    char login[USERNAME_LEN] = {0}; 
    char password[ENCODED_LEN] = {0}; 
    char role[BUF_LEN] = {0};
    char root_path[PATH_MAX] = {0};
    char file_mask[PASS_LEN] = {0};
    char size_lim[BUF_LEN] = {0};
    char rate_lim[BUF_LEN] = {0};
    char con_lim[BUF_LEN] = {0};

    strcpy(login, "text");
    strcpy(password, "text");
    strcpy(role, "user");
    strcpy(root_path, "text");
    strcpy(file_mask, "text");
    strcpy(size_lim, "0");
    strcpy(rate_lim, "0");
    strcpy(con_lim, "0");

    //проверка работы функции
    assert(Add(login, password, role, root_path, file_mask, 
            size_lim, rate_lim, con_lim) == 0);

    //проверка, что в файл действительно записалась новая строка
    FILE* fp = fopen(CONFIG_FILE, "r");
    if (fp == NULL)    {
        perror("Error occured while opening users.conf");
        return;
    }

    char buffer[BUF_LEN * 2]; 
    int count_line = 0;
    while (fgets(buffer, sizeof(buffer), fp) != NULL)    {
        count_line++;
    }

    assert(count_line == 1);
    fclose(fp);

    printf("test_add: passed\n");
}

void Test_Change(void)
{
    //проверка, что функции работают
    assert(Change(1, 1, "admin") == 0);
    assert(Change(1, 2, "1") == 0);
    assert(Change(1, 3, "2") == 0);
    assert(Change(1, 4, "3") == 0);

    //проверка, что в файле действительно изменилась строка
    FILE* fp = fopen(CONFIG_FILE, "r");
    if (fp == NULL)    {
        perror("Error occured while opening users.conf");
        return;
    }

    char buffer[BUF_LEN * 2]; 
    fgets(buffer, sizeof(buffer), fp);
    char* token = strtok(buffer, ":");
    token = strtok(NULL, ":");
    token = strtok(NULL, ":");
    assert(strcmp(token, "admin") == 0);
    token = strtok(NULL, ":");
    token = strtok(NULL, ":");
    token = strtok(NULL, ":");
    token = strtok(NULL, ":");
    assert(strcmp(token, "1") == 0);
    token = strtok(NULL, ":");
    assert(strcmp(token, "2") == 0);
    token = strtok(NULL, ":");
    assert(strcmp(token, "3\n") == 0);

    fclose(fp);
    printf("test_change: passed\n");
}

void Test_Delete(void)
{
    //проверка, что функция работает
    assert(Delete(1) == 0);

    //проверка, что в файле действительно удалилась строка
    FILE* fp = fopen(CONFIG_FILE, "r");
    if (fp == NULL)    {
        perror("Error occured while opening users.conf");
        return;
    }

    char buffer[BUF_LEN * 2]; 
    int count_line = 0;
    while (fgets(buffer, sizeof(buffer), fp) != NULL)    {
        count_line++;
    }

    assert(count_line == 0);
    fclose(fp);

    printf("test_delete: passed\n");
}

int main(void)
{
    Test_Add();
    Test_Change();
    Test_Delete();

    printf("All change/add/delete tests passed\n");
    return 0;
}