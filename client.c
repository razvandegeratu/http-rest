#include <stdlib.h>     /* exit, atoi, malloc, free */
#include <stdio.h>      /* printf, snprintf */
#include <unistd.h>     /* read, write, close */
#include <string.h>     /* memcpy, memset, strstr, strdup, strchr */
#include <sys/socket.h> /* socket, connect */
#include <netinet/in.h> /* struct sockaddr_in */
#include <netdb.h>      /* struct hostent */
#include <arpa/inet.h>  /* inet_addr */
#include "helpers.h"    /* open_connection, send_to_server, receive_from_server, close_connection */
#include "requests.h"   /* compute_get_request, compute_post_request, compute_delete_request */
#include "parson.h"     /* Parson JSON library */

/* Server details */
#define HOST "63.32.125.183"
#define PORT 8081
#define MAX_RETRIES 1

/* Globals to hold cookies and JWT */
static char *session_cookie = NULL;  /* Admin session cookie */
static char *user_cookie    = NULL;  /* User session cookie */
static char *jwt_token      = NULL;  /* JWT for library access */

/* read_line()
 * Read a line from stdin, strip newline, return malloc’d string.
 */
static char *read_line()
{
    char buf[256];
    if (!fgets(buf, sizeof(buf), stdin))
        return NULL;
    size_t len = strcspn(buf, "\r\n");
    buf[len] = '\0';
    return strdup(buf);
}

/* read_value(key)
 * Prompt "key=" and read the value from stdin.
 */
static char *read_value(const char *expected_key)
{
    printf("%s=", expected_key);
    fflush(stdout);
    return read_line();
}

/* send_request_with_retry(message, out_status)
 * Send HTTP request, retry on 5xx up to MAX_RETRIES, return response string.
 */
static char *send_request_with_retry(const char *message, int *out_status)
{
    char *resp = NULL;
    int status = 0, attempt = 0;
    do {
        int sockfd = open_connection(HOST, PORT, AF_INET, SOCK_STREAM, 0);
        send_to_server(sockfd, (char *)message);
        free(resp);
        resp = receive_from_server(sockfd);
        close_connection(sockfd);
        if (sscanf(resp, "HTTP/%*s %d", &status) != 1)
            status = 0;
        attempt++;
    } while (status >= 500 && status < 600 && attempt < MAX_RETRIES);
    *out_status = status;
    return resp;
}

/* add_authorization(req, token)
 * Inject "Authorization: Bearer <token>" header into raw HTTP request.
 */
static char *add_authorization(char *req, const char *token)
{
    char *p = strstr(req, "\r\n");
    if (!p) return req;
    p += 2;  /* skip CRLF */
    char hdr[256];
    snprintf(hdr, sizeof(hdr), "Authorization: Bearer %s\r\n", token);
    size_t newlen = strlen(req) + strlen(hdr) + 1;
    char *out = malloc(newlen);
    out[0] = '\0';
    strncat(out, req, p - req);
    strcat(out, hdr);
    strcat(out, p);
    free(req);
    return out;
}

/* Function declarations for commands */
static void cmd_login_admin(void);
static void cmd_add_user(void);
static void cmd_get_users(void);
static void cmd_delete_user(void);
static void cmd_logout_admin(void);
static void cmd_login(void);
static void cmd_get_access(void);
static void cmd_get_movies(void);
static void cmd_get_movie(void);
static void cmd_add_movie(void);
static void cmd_delete_movie(void);
static void cmd_update_movie(void);
static void cmd_get_collections(void);
static void cmd_get_collection(void);
static void cmd_add_collection(void);
static void cmd_delete_collection(void);
static void cmd_add_movie_to_collection(void);
static void cmd_delete_movie_from_collection(void);
static void cmd_logout(void);

/* Command table */
typedef void (*cmd_fn)();
struct {
    const char *name;
    cmd_fn fn;
} commands[] = {
    {"login_admin",             cmd_login_admin},
    {"add_user",                cmd_add_user},
    {"get_users",               cmd_get_users},
    {"delete_user",             cmd_delete_user},
    {"logout_admin",            cmd_logout_admin},
    {"login",                   cmd_login},
    {"get_access",              cmd_get_access},
    {"get_movies",              cmd_get_movies},
    {"get_movie",               cmd_get_movie},
    {"add_movie",               cmd_add_movie},
    {"delete_movie",            cmd_delete_movie},
    {"update_movie",            cmd_update_movie},
    {"get_collections",         cmd_get_collections},
    {"get_collection",          cmd_get_collection},
    {"add_collection",          cmd_add_collection},
    {"delete_collection",       cmd_delete_collection},
    {"add_movie_to_collection", cmd_add_movie_to_collection},
    {"delete_movie_from_collection", cmd_delete_movie_from_collection},
    {"logout",                  cmd_logout},
    {NULL, NULL}
};

/* main()
 * Read commands in a loop, dispatch, exit on "exit".
 */
int main()
{
    char *cmd;
    while ((cmd = read_line())) {
        if (strcmp(cmd, "exit") == 0) {
            free(cmd);
            break;
        }
        int found = 0;
        for (int i = 0; commands[i].name; i++) {
            if (strcmp(cmd, commands[i].name) == 0) {
                commands[i].fn();
                found = 1;
                break;
            }
        }
        if (!found)
            printf("ERROR: Unknown command '%s'\n", cmd);
        free(cmd);
    }
    free(session_cookie);
    free(user_cookie);
    free(jwt_token);
    return 0;
}

/* cmd_login_admin()
 * Admin login: POST /api/v1/tema/admin/login with JSON {username,password}.
 * Captures Set-Cookie header.
 */
static void cmd_login_admin(void)
{
    char *username = read_value("username");
    char *password = read_value("password");
    if (!username || !password) {
        printf("ERROR: Missing username or password\n");
        free(username); free(password);
        return;
    }

    /* Build JSON body */
    JSON_Value  *root = json_value_init_object();
    JSON_Object *ob   = json_value_get_object(root);
    json_object_set_string(ob, "username", username);
    json_object_set_string(ob, "password", password);
    char *body = json_serialize_to_string(root);

    /* Send request */
    char *msg = compute_post_request(
        HOST, "/api/v1/tema/admin/login",
        "application/json", (char *[]){body}, 1,
        NULL, 0);

    int status;
    char *resp = send_request_with_retry(msg, &status);
    if (status >= 200 && status < 300) {
        /* Extract Set-Cookie */
        char *hdr = strstr(resp, "Set-Cookie:");
        if (hdr) {
            char cookie[256];
            if (sscanf(hdr, "Set-Cookie: %255[^;\r\n]", cookie) == 1) {
                free(session_cookie);
                session_cookie = strdup(cookie);
                printf("SUCCESS: Admin authenticated\n");
            } else {
                printf("ERROR: Failed to parse session cookie\n");
            }
        } else {
            printf("ERROR: No Set-Cookie header\n");
        }
    } else {
        printf("ERROR: %d - Admin login failed\n", status);
    }

    /* Cleanup */
    json_free_serialized_string(body);
    json_value_free(root);
    free(msg);
    free(resp);
    free(username);
    free(password);
}

/* cmd_add_user()
 * Admin-only: POST /api/v1/tema/admin/users with JSON {username,password}.
 */
static void cmd_add_user(void)
{
    if (!session_cookie) {
        printf("ERROR: Admin role required\n");
        return;
    }
    char *username = read_value("username");
    char *password = read_value("password");
    if (!username || !password) {
        printf("ERROR: Missing username or password\n");
        free(username); free(password);
        return;
    }

    /* Build JSON */
    JSON_Value  *root = json_value_init_object();
    JSON_Object *ob   = json_value_get_object(root);
    json_object_set_string(ob, "username", username);
    json_object_set_string(ob, "password", password);
    char *body = json_serialize_to_string(root);

    /* Send request with cookie */
    char *msg = compute_post_request(
        HOST, "/api/v1/tema/admin/users",
        "application/json", (char *[]){body}, 1,
        (char *[]){session_cookie}, 1);

    int status;
    char *resp = send_request_with_retry(msg, &status);
    if (status >= 200 && status < 300)
        printf("SUCCESS: User added\n");
    else
        printf("ERROR: %d - Add user failed\n", status);

    /* Cleanup */
    json_free_serialized_string(body);
    json_value_free(root);
    free(msg);
    free(resp);
    free(username);
    free(password);
}

/* cmd_get_users()
 * Admin-only: GET /api/v1/tema/admin/users, parse JSON array or object.users.
 */
static void cmd_get_users(void)
{
    if (!session_cookie) {
        printf("ERROR: Admin role required\n");
        return;
    }

    char *msg = compute_get_request(
        HOST, "/api/v1/tema/admin/users",
        NULL, (char *[]){session_cookie}, 1);

    int status;
    char *resp = send_request_with_retry(msg, &status);
    if (status >= 200 && status < 300) {
        /* Extract JSON body */
        char *json_text = basic_extract_json_response(resp);
        JSON_Value *root = json_parse_string(json_text);
        JSON_Value_Type t = json_value_get_type(root);
        JSON_Array *arr = NULL;

        if (t == JSONArray) {
            arr = json_value_get_array(root);
        } else {
            /* object with "users" field */
            JSON_Object *ob= json_value_get_object(root);
            arr = json_object_get_array(ob, "users");
        }

        printf("SUCCESS: Users list\n");
        if (arr) {
            for (size_t i = 0; i < json_array_get_count(arr); i++) {
                JSON_Object *u   = json_array_get_object(arr, i);
                int          id  = (int)json_object_get_number(u, "id");
                const char  *usr = json_object_get_string(u, "username");
                const char  *pwd = json_object_get_string(u, "password");
                printf("#%d %s:%s\n", id, usr, pwd);
            }
        }
        json_value_free(root);
    } else {
        printf("ERROR: %d - Get users failed\n", status);
    }

    free(msg);
    free(resp);
}

/* cmd_delete_user()
 * Admin-only: DELETE /api/v1/tema/admin/users/<username>
 */
static void cmd_delete_user(void)
{
    if (!session_cookie) {
        printf("ERROR: Admin role required\n");
        return;
    }
    char *username = read_value("username");
    if (!username) {
        printf("ERROR: Missing username\n");
        return;
    }

    /* Build URL */
    char url[128];
    snprintf(url, sizeof(url),
             "/api/v1/tema/admin/users/%s", username);

    char *req = compute_delete_request(
        HOST, url, &session_cookie, 1);

    int status;
    char *resp = send_request_with_retry(req, &status);
    if (status >= 200 && status < 300)
        printf("SUCCESS: User deleted\n");
    else
        printf("ERROR: %d - Delete user failed\n", status);

    free(username);
    free(req);
    free(resp);
}

/* cmd_logout_admin()
 * Admin-only: GET /api/v1/tema/admin/logout, clears session cookie.
 */
static void cmd_logout_admin(void)
{
    if (!session_cookie) {
        printf("ERROR: Not authenticated\n");
        return;
    }
    char *msg = compute_get_request(
        HOST, "/api/v1/tema/admin/logout",
        NULL, (char *[]){session_cookie}, 1);
    int status;
    char *resp = send_request_with_retry(msg, &status);
    if (status >= 200 && status < 300) {
        free(session_cookie);
        session_cookie = NULL;
        printf("SUCCESS: Admin logged out\n");
    } else {
        printf("ERROR: %d - Admin logout failed\n", status);
    }
    free(msg);
    free(resp);
}

/* cmd_login()
 * User login: POST /api/v1/tema/user/login with JSON {admin_username,username,password}.
 * Captures Set-Cookie header.
 */
static void cmd_login(void)
{
    char *au = read_value("admin_username");
    char *uu = read_value("username");
    char *pw = read_value("password");
    if (!au || !uu || !pw) {
        printf("ERROR: Missing fields\n");
        free(au); free(uu); free(pw);
        return;
    }

    /* Build JSON */
    JSON_Value *root = json_value_init_object();
    JSON_Object *ob  = json_value_get_object(root);
    json_object_set_string(ob, "admin_username", au);
    json_object_set_string(ob, "username",       uu);
    json_object_set_string(ob, "password",       pw);
    char *body = json_serialize_to_string(root);

    /* Send request */
    char *msg = compute_post_request(
        HOST, "/api/v1/tema/user/login",
        "application/json", (char *[]){body}, 1, NULL, 0);

    int status;
    char *resp = send_request_with_retry(msg, &status);
    if (status >= 200 && status < 300) {
        /* Extract Set-Cookie */
        char *h = strstr(resp, "Set-Cookie:");
        if (h) {
            char cookie[256];
            if (sscanf(h, "Set-Cookie: %255[^;\r\n]", cookie) == 1) {
                free(user_cookie);
                user_cookie = strdup(cookie);
                printf("SUCCESS: User authenticated\n");
            }
        }
    } else {
        printf("ERROR: %d - User login failed\n", status);
    }

    /* Cleanup */
    json_free_serialized_string(body);
    json_value_free(root);
    free(msg);
    free(resp);
    free(au); free(uu); free(pw);
}

/* cmd_get_access()
 * GET /api/v1/tema/library/access with user cookie to obtain JWT.
 */
static void cmd_get_access(void)
{
    if (!user_cookie) {
        printf("ERROR: Not authenticated\n");
        return;
    }
    char *msg = compute_get_request(
        HOST, "/api/v1/tema/library/access",
        NULL, (char *[]){user_cookie}, 1);
    int status;
    char *resp = send_request_with_retry(msg, &status);
    if (status >= 200 && status < 300) {
        /* Parse JSON { "token": ... } */
        JSON_Value *root = json_parse_string(
            basic_extract_json_response(resp));
        JSON_Object *ob  = json_value_get_object(root);
        free(jwt_token);
        jwt_token = strdup(json_object_get_string(ob, "token"));
        json_value_free(root);
        printf("SUCCESS: JWT token received\n");
    } else {
        printf("ERROR: %d - Access request failed\n", status);
    }
    free(msg);
    free(resp);
}

/* cmd_get_movies()
 * GET /api/v1/tema/library/movies with Bearer JWT, list all movies.
 */
static void cmd_get_movies(void)
{
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        return;
    }

    /* Build GET request */
    char *req0 = compute_get_request(
        HOST, "/api/v1/tema/library/movies", NULL, NULL, 0);
    char *msg  = add_authorization(req0, jwt_token);

    int status;
    char *resp = send_request_with_retry(msg, &status);
    free(msg);

    if (status < 200 || status >= 300) {
        printf("ERROR: %d - Get movies failed\n", status);
        free(resp);
        return;
    }

    /* Extract JSON and parse array or object.movies */
    char *body = basic_extract_json_response(resp);
    JSON_Value *root = json_parse_string(body);
    JSON_Value_Type t = json_value_get_type(root);
    JSON_Array *arr = NULL;
    if (t == JSONArray) {
        arr = json_value_get_array(root);
    } else {
        JSON_Object *ob= json_value_get_object(root);
        arr = json_object_get_array(ob, "movies");
    }

    printf("SUCCESS: Movie list\n");
    if (arr) {
        for (size_t i = 0; i < json_array_get_count(arr); i++) {
            JSON_Object *m    = json_array_get_object(arr, i);
            int          id   = (int)json_object_get_number(m, "id");
            const char  *tit  = json_object_get_string(m, "title");
            printf("#%d %s\n", id, tit);
        }
    }

    json_value_free(root);
    free(resp);
}

/* cmd_get_movie()
 * GET /api/v1/tema/library/movies/<id> with Bearer JWT, print raw JSON details.
 */
static void cmd_get_movie(void)
{
    char *idstr = read_value("id");
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        free(idstr);
        return;
    }
    if (!idstr) {
        printf("ERROR: Missing field id\n");
        return;
    }
    char path[128];
    snprintf(path, sizeof(path),
             "/api/v1/tema/library/movies/%s", idstr);
    char *req0 = compute_get_request(HOST, path, NULL, NULL, 0);
    char *msg  = add_authorization(req0, jwt_token);
    int status;
    char *resp = send_request_with_retry(msg, &status);

    if (status >= 200 && status < 300) {
        char *json = basic_extract_json_response(resp);
        printf("%s\n", json);
    } else {
        printf("ERROR: %d - Movie id=%s not found\n", status, idstr);
    }

    free(idstr);
    free(msg);
    free(resp);
}

/* cmd_add_movie()
 * POST /api/v1/tema/library/movies with JSON {title,year,description,rating}.
 */
static void cmd_add_movie(void)
{
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        return;
    }
    char *title = read_value("title");
    char *year  = read_value("year");
    char *desc  = read_value("description");
    char *rate  = read_value("rating");

    /* Build JSON */
    JSON_Value  *root = json_value_init_object();
    JSON_Object *ob   = json_value_get_object(root);
    json_object_set_string(ob, "title", title);
    json_object_set_number(ob, "year", atoi(year));
    json_object_set_string(ob, "description", desc);
    json_object_set_number(ob, "rating", atof(rate));
    char *body = json_serialize_to_string(root);

    /* Send POST */
    char *m0  = compute_post_request(
        HOST, "/api/v1/tema/library/movies",
        "application/json", (char *[]){body}, 1, NULL, 0);
    char *msg = add_authorization(m0, jwt_token);

    int status;
    char *resp = send_request_with_retry(msg, &status);
    if (status >= 200 && status < 300)
        printf("SUCCESS: Movie added\n");
    else
        printf("ERROR: %d - Add movie failed\n", status);

    /* Cleanup */
    json_free_serialized_string(body);
    json_value_free(root);
    free(title); free(year); free(desc); free(rate);
    free(msg); free(resp);
}

/* cmd_delete_movie()
 * DELETE /api/v1/tema/library/movies/<id> with Bearer JWT.
 */
static void cmd_delete_movie(void)
{
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        return;
    }
    char *id = read_value("id");
    if (!id) return;

    char url[128];
    snprintf(url, sizeof(url),
             "/api/v1/tema/library/movies/%s", id);
    char *req0 = compute_delete_request(HOST, url, NULL, 0);
    char *req  = add_authorization(req0, jwt_token);

    int status;
    char *resp = send_request_with_retry(req, &status);
    if (status >= 200 && status < 300)
        printf("SUCCESS: Movie deleted\n");
    else
        printf("ERROR: %d - Delete movie failed\n", status);

    free(id);
    free(req);
    free(resp);
}

/* cmd_update_movie()
 * PUT /api/v1/tema/library/movies/<id> with JSON {title,year,description,rating}.
 */
static void cmd_update_movie(void)
{
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        return;
    }
    char *idstr = read_value("id");
    char *title = read_value("title");
    char *year  = read_value("year");
    char *desc  = read_value("description");
    char *rate  = read_value("rating");
    if (!idstr || !title || !year || !desc || !rate) {
        printf("ERROR: Missing fields for update\n");
        free(idstr); free(title); free(year); free(desc); free(rate);
        return;
    }

    /* Build JSON */
    JSON_Value  *root = json_value_init_object();
    JSON_Object *ob   = json_value_get_object(root);
    json_object_set_string(ob, "title", title);
    json_object_set_number(ob, "year", atoi(year));
    json_object_set_string(ob, "description", desc);
    json_object_set_number(ob, "rating", atof(rate));
    char *body = json_serialize_to_string(root);

    /* Build PUT request by modifying POST */
    char path[128];
    snprintf(path, sizeof(path),
             "/api/v1/tema/library/movies/%s", idstr);
    char *req0 = compute_post_request(
        HOST, path,
        "application/json", (char *[]){body}, 1, NULL, 0);
    memcpy(req0, "PUT ", 4);
    char *msg = add_authorization(req0, jwt_token);

    int status;
    char *resp = send_request_with_retry(msg, &status);
    if (status >= 200 && status < 300)
        printf("SUCCESS: Movie updated\n");
    else
        printf("ERROR: %d - Update movie failed\n", status);

    /* Cleanup */
    json_free_serialized_string(body);
    json_value_free(root);
    free(idstr); free(title); free(year); free(desc); free(rate);
    free(msg); free(resp);
}

/* cmd_get_collections()
 * GET /api/v1/tema/library/collections with Bearer JWT, list all collections.
 */
static void cmd_get_collections(void)
{
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        return;
    }

    char *req0 = compute_get_request(
        HOST, "/api/v1/tema/library/collections", NULL, NULL, 0);
    char *msg  = add_authorization(req0, jwt_token);

    int status;
    char *resp = send_request_with_retry(msg, &status);
    free(msg);

    if (status < 200 || status >= 300) {
        printf("ERROR: %d - Get collections failed\n", status);
        free(resp);
        return;
    }

    /* Strip headers */
    char *body = strstr(resp, "\r\n\r\n");
    if (body) body += 4; else body = resp;

    /* Parse JSON array or object.collections */
    JSON_Value *root_val = json_parse_string(body);
    JSON_Array *arr = NULL;
    if (json_value_get_type(root_val) == JSONArray) {
        arr = json_value_get_array(root_val);
    } else {
        JSON_Object *ob= json_value_get_object(root_val);
        arr = json_object_get_array(ob, "collections");
    }

    printf("SUCCESS: Collections list\n");
    if (arr) {
        for (size_t i = 0; i < json_array_get_count(arr); i++) {
            JSON_Object *col = json_array_get_object(arr, i);
            int id          = (int)json_object_get_number(col, "id");
            const char *ttl = json_object_get_string(col, "title");
            printf("#%d: %s\n", id, ttl);
        }
    }
    json_value_free(root_val);
    free(resp);
}

/* cmd_get_collection()
 * GET /api/v1/tema/library/collections/<id> with Bearer JWT, show details.
 */
static void cmd_get_collection(void)
{
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        return;
    }
    char *idstr = read_value("id");
    if (!idstr) {
        printf("ERROR: Missing field id\n");
        return;
    }

    /* Build URL */
    char path[128];
    snprintf(path, sizeof(path),
             "/api/v1/tema/library/collections/%s", idstr);

    char *req0 = compute_get_request(HOST, path, NULL, NULL, 0);
    char *msg  = add_authorization(req0, jwt_token);
    int status;
    char *resp = send_request_with_retry(msg, &status);

    if (status >= 200 && status < 300) {
        /* Extract JSON */
        char *body = basic_extract_json_response(resp);
        JSON_Value *root_val = json_parse_string(body);
        JSON_Object *root = json_value_get_object(root_val);

        printf("SUCCESS: Collection details\n");
        printf("title: %s\n", json_object_get_string(root, "title"));
        printf("owner: %s\n", json_object_get_string(root, "owner"));

        /* List movies in collection */
        JSON_Array *movies = json_object_get_array(root, "movies");
        for (size_t i = 0; i < json_array_get_count(movies); i++) {
            JSON_Object *m = json_array_get_object(movies, i);
            printf("#%d: %s\n",
                   (int)json_object_get_number(m, "id"),
                   json_object_get_string(m, "title"));
        }

        json_value_free(root_val);
    } else {
        printf("ERROR: %d - Collection id=%s not found\n", status, idstr);
    }

    free(idstr);
    free(msg);
    free(resp);
}

/*
 * cmd_add_collection()
 * POST /api/v1/tema/library/collections with JSON {title}, then
 * for each movie id, POST /collections/col_id/movies with JSON id.
 *
 */
static void cmd_add_collection(void)
{
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        return;
    }

    /* Read title and number of movies */
    char *title = read_value("title");
    char *nstr  = read_value("num_movies");
    if (!title || !nstr) {
        printf("ERROR: Missing title or num_movies\n");
        free(title);
        free(nstr);
        return;
    }
    int n = atoi(nstr);

    /* Read each movie ID */
    char **movie_ids = malloc(n * sizeof(*movie_ids));
    if (!movie_ids) {
        printf("ERROR: Allocation failed\n");
        free(title);
        free(nstr);
        return;
    }
    for (int i = 0; i < n; i++) {
        char key[32];
        snprintf(key, sizeof(key), "movie_id[%d]", i);
        movie_ids[i] = read_value(key);
        if (!movie_ids[i]) {
            printf("ERROR: Missing movie_id[%d]\n", i);
            for (int j = 0; j < i; j++) free(movie_ids[j]);
            free(movie_ids);
            free(title);
            free(nstr);
            return;
        }
    }

    /* Build JSON for creating the collection */
    JSON_Value  *root = json_value_init_object();
    JSON_Object *ob   = json_value_get_object(root);
    json_object_set_string(ob, "title", title);
    char *body = json_serialize_to_string(root);

    /* Send POST to create collection */
    char *m0   = compute_post_request(
        HOST, "/api/v1/tema/library/collections",
        "application/json", (char *[]){body}, 1, NULL, 0);
    char *req  = add_authorization(m0, jwt_token);
    int   status;
    char *resp = send_request_with_retry(req, &status);

    if (status < 200 || status >= 300) {
        printf("ERROR: %d - Add collection failed\n", status);
        /* Cleanup and return */
        json_free_serialized_string(body);
        json_value_free(root);
        free(req);
        free(resp);
        for (int i = 0; i < n; i++) free(movie_ids[i]);
        free(movie_ids);
        free(title);
        free(nstr);
        return;
    }

    /* Parse returned collection ID */
    JSON_Value  *rval = json_parse_string(
        basic_extract_json_response(resp));
    JSON_Object *robj = json_value_get_object(rval);
    int col_id = (int)json_object_get_number(robj, "id");
    json_value_free(rval);

    /* Add each movie to the new collection */
    for (int i = 0; i < n; i++) {
        /* Build JSON for this movie */
        JSON_Value  *mv_root = json_value_init_object();
        JSON_Object *mv_ob   = json_value_get_object(mv_root);
        json_object_set_number(mv_ob, "id", atoi(movie_ids[i]));
        char *mbody = json_serialize_to_string(mv_root);

        /* Build URL */
        char path[128];
        snprintf(path, sizeof(path),
                 "/api/v1/tema/library/collections/%d/movies", col_id);

        /* Send POST */
        char *m1    = compute_post_request(
            HOST, path,
            "application/json", (char *[]){mbody}, 1, NULL, 0);
        char *r1    = add_authorization(m1, jwt_token);
        int   s1;
        char *rresp = send_request_with_retry(r1, &s1);

        /* Check for failure */
        if (s1 < 200 || s1 >= 300) {
            printf("ERROR: %d - Add to collection failed\n", s1);
            /* Cleanup movie-specific and all earlier resources */
            free(r1);
            free(rresp);
            json_free_serialized_string(mbody);
            json_value_free(mv_root);

            json_free_serialized_string(body);
            json_value_free(root);
            free(req);
            free(resp);
            for (int j = 0; j < n; j++) free(movie_ids[j]);
            free(movie_ids);
            free(title);
            free(nstr);
            return;
        }

        /* Cleanup for this iteration */
        free(r1);
        free(rresp);
        json_free_serialized_string(mbody);
        json_value_free(mv_root);
    }

    /* Success */
    printf("SUCCESS: Collection added\n");

    /* Final cleanup */
    json_free_serialized_string(body);
    json_value_free(root);
    free(req);
    free(resp);
    for (int i = 0; i < n; i++) free(movie_ids[i]);
    free(movie_ids);
    free(title);
    free(nstr);
}

/* 
 * DELETE /api/v1/tema/library/collections/id
 */
static void cmd_delete_collection(void)
{
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        return;
    }
    char *id = read_value("id");
    if (!id) return;

    /* Build URL */
    char url[128];
    snprintf(url, sizeof(url),
             "/api/v1/tema/library/collections/%s", id);
    char *req0 = compute_delete_request(HOST, url, NULL, 0);
    char *req  = add_authorization(req0, jwt_token);

    int status;
    char *resp = send_request_with_retry(req, &status);
    if (status >= 200 && status < 300)
        printf("SUCCESS: Collection deleted\n");
    else
        printf("ERROR: %d - Delete collection failed\n", status);

    free(id);
    free(req);
    free(resp);
}

/*
 * POST /collections/col_id/movies with JSON { "id": mov_id }.
 */
static void cmd_add_movie_to_collection(void)
{
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        return;
    }
    char *col_id = read_value("collection_id");
    char *mov_id = read_value("movie_id");
    if (!col_id || !mov_id) {
        printf("ERROR: Missing fields\n");
        free(col_id); free(mov_id);
        return;
    }

    /* Build URL */
    char path[128];
    snprintf(path, sizeof(path),
             "/api/v1/tema/library/collections/%s/movies", col_id);

    /* Build JSON */
    JSON_Value  *root = json_value_init_object();
    JSON_Object *ob   = json_value_get_object(root);
    json_object_set_number(ob, "id", atoi(mov_id));
    char *body = json_serialize_to_string(root);

    /* Send POST */
    char *m0   = compute_post_request(
        HOST, path,
        "application/json", (char *[]){body}, 1, NULL, 0);
    char *msg  = add_authorization(m0, jwt_token);

    int status;
    char *resp = send_request_with_retry(msg, &status);
    if (status >= 200 && status < 300)
        printf("SUCCESS: Movie added to collection\n");
    else
        printf("ERROR: %d - Add to collection failed\n", status);

    /* Cleanup */
    json_free_serialized_string(body);
    json_value_free(root);
    free(col_id); free(mov_id);
    free(msg); free(resp);
}

/*
 * DELETE /collections/col_id/movies/mov_id
 */
static void cmd_delete_movie_from_collection(void)
{
    if (!jwt_token) {
        printf("ERROR: No library access\n");
        return;
    }
    char *col_id = read_value("collection_id");
    char *mov_id = read_value("movie_id");
    if (!col_id || !mov_id) {
        free(col_id); free(mov_id);
        return;
    }

    /* Build URL */
    char url[128];
    snprintf(url, sizeof(url),
             "/api/v1/tema/library/collections/%s/movies/%s", col_id, mov_id);
    char *req0 = compute_delete_request(HOST, url, NULL, 0);
    char *req  = add_authorization(req0, jwt_token);

    int status;
    char *resp = send_request_with_retry(req, &status);
    if (status >= 200 && status < 300)
        printf("SUCCESS: Movie removed from collection\n");
    else
        printf("ERROR: %d - Remove from collection failed\n", status);

    free(col_id); free(mov_id);
    free(req); free(resp);
}

/*
 * User logout: GET /api/v1/tema/user/logout, clears user_cookie and jwt_token.
 */
static void cmd_logout(void)
{
    if (!user_cookie) {
        printf("ERROR: Not authenticated\n");
        return;
    }
    char *msg = compute_get_request(
        HOST, "/api/v1/tema/user/logout",
        NULL, (char *[]){user_cookie}, 1);
    int status;
    char *resp = send_request_with_retry(msg, &status);
    if (status >= 200 && status < 300) {
        free(user_cookie);
        user_cookie = NULL;
        free(jwt_token);
        jwt_token = NULL;
        printf("SUCCESS: User logged out\n");
    } else {
        printf("ERROR: %d - User logout failed\n", status);
    }
    free(msg);
    free(resp);
}
