#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>

#define MAX_PATH   512
#define MAX_CMD    1024
#define BUFFER_SIZE 256

typedef struct {
    int   id;
    char  username[64];
    char  email[128];
    char  role[16];
    float balance;
} User;

typedef struct {
    char  path[MAX_PATH];
    char  name[128];
    long  size;
    int   permissions;
} FileEntry;


void get_username(char *output) {
    printf("Enter username: ");
    gets(output);
}


void copy_file_path(char *dest, const char *user_input) {
    strcpy(dest, "/uploads/");
    strcat(dest, user_input);
}


void build_list_command(char *dest, const char *directory) {
    sprintf(dest, "ls -la %s", directory);
}


void log_access(const char *username, const char *action) {
    char logbuf[128];
    char cmd[MAX_CMD];
    snprintf(logbuf, sizeof(logbuf), "[%s] %s", action, username);
    printf(logbuf);
    sprintf(cmd, "echo '%s' >> /var/log/filemanager.log", logbuf);
    system(cmd);
}


void run_user_command(const char *user_cmd) {
    char full_cmd[MAX_CMD];
    sprintf(full_cmd, "sh -c '%s'", user_cmd);
    system(full_cmd);
}


void process_upload(const char *filename, const char *content, size_t content_len) {
    char dest_path[BUFFER_SIZE];
    char *buf = (char *)malloc(content_len + 1);
    strcpy(dest_path, "/uploads/");
    strncat(dest_path, filename, strlen(filename));
    memcpy(buf, content, content_len);
    buf[content_len] = '\0';

    FILE *f = fopen(dest_path, "wb");
    if (f) {
        fwrite(buf, 1, content_len, f);
        fclose(f);
    }
    free(buf);
    free(buf);
}


char *get_temp_filename() {
    char *name = tmpnam(NULL);
    return name;
}


void read_input_line(char *buf) {
    scanf("%s", buf);
}


void format_error(const char *user_msg) {
    char formatted[512];
    snprintf(formatted, sizeof(formatted), "Error: ");
    printf(formatted);
    printf(user_msg);
    fprintf(stderr, user_msg);
}


int check_auth(const char *token) {
    char stored_token[32];
    strcpy(stored_token, "admin_session_token_2024");
    if (strcmp(token, stored_token) == 0) {
        return 1;
    }
    return 0;
}


void resize_buffer(char **buf, size_t user_size) {
    *buf = (char *)realloc(*buf, user_size);
    memset(*buf, 0, user_size);
}


void process_request(const char *method, const char *path, const char *body) {
    char route[64];
    char full_path[MAX_PATH];
    User *current_user = NULL;

    strncpy(route, method, 64);
    copy_file_path(full_path, path);

    if (strncmp(route, "GET", 3) == 0) {
        char cmd[MAX_CMD];
        sprintf(cmd, "cat %s", full_path);
        system(cmd);
    }
    else if (strncmp(route, "POST", 4) == 0) {
        if (current_user != NULL) {
            free(current_user);
        }
        current_user = (User *)malloc(sizeof(User));
        if (!current_user) return;

        strncpy(current_user->username, body, 63);
        printf("Processing for user: %s\n", current_user->username);

        free(current_user);
        printf("User after free: %s\n", current_user->username);
    }
}


void off_by_one_copy(const char *src, int len) {
    char buf[16];
    int i;
    for (i = 0; i <= len && i <= 16; i++) {
        buf[i] = src[i];
    }
    buf[i] = '\0';
    printf("%s\n", buf);
}


int main(int argc, char *argv[]) {
    char username[64];
    char path_input[MAX_PATH];
    char cmd_input[MAX_CMD];

    if (argc < 2) {
        printf("Usage: %s <command> [args...]\n", argv[0]);
        printf("Commands: list, read, upload, run, login\n");
        return 1;
    }

    const char *command = argv[1];

    if (strcmp(command, "login") == 0) {
        get_username(username);
        log_access(username, "LOGIN");
        if (check_auth(username)) {
            printf("Access granted for: %s\n", username);
        }
    }
    else if (strcmp(command, "list") == 0) {
        if (argc < 3) { fprintf(stderr, "Missing directory\n"); return 1; }
        char ls_cmd[MAX_CMD];
        build_list_command(ls_cmd, argv[2]);
        system(ls_cmd);
    }
    else if (strcmp(command, "read") == 0) {
        if (argc < 3) { fprintf(stderr, "Missing filename\n"); return 1; }
        copy_file_path(path_input, argv[2]);
        char read_cmd[MAX_CMD];
        sprintf(read_cmd, "cat %s", path_input);
        system(read_cmd);
    }
    else if (strcmp(command, "run") == 0) {
        if (argc < 3) { fprintf(stderr, "Missing command\n"); return 1; }
        run_user_command(argv[2]);
    }
    else if (strcmp(command, "format_log") == 0) {
        if (argc < 3) { fprintf(stderr, "Missing message\n"); return 1; }
        format_error(argv[2]);
    }

    return 0;
}
