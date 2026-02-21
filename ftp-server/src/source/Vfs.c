#include "Vfs.h"

/*root-директория пользователя; Запрет выхода за пределы root; Защита от path traversal (../).
NULL, если атака обнаружена.*/
char* Resolve_Vfs_Path(const char *user_root, const char *client_path, char *resolved_buffer) 
{
    char temp_path[PATH_MAX];
    
    if (client_path[0] == '/') {
        snprintf(temp_path, PATH_MAX, "%s%s", user_root, client_path);
    } else {
        snprintf(temp_path, PATH_MAX, "%s/%s", user_root, client_path);
    }

    if (realpath(temp_path, resolved_buffer) == NULL) { // Если файла нет, realpath вернет NULL
        return NULL;
    }

    if (strncmp(resolved_buffer, user_root, strlen(user_root)) != 0) {  //начинается ли итоговый путь с корня пользователя
        return NULL;
    }

    return resolved_buffer;
}