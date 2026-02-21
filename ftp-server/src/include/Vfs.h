#ifndef VFS_H
#define VFS_H
#include "Header.h"

char* Resolve_Vfs_Path(const char *user_root, const char *client_path, char *resolved_buffer);

#endif