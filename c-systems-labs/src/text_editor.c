#include "text_editor.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum {
    TE_INITIAL_CAP = 256
};

static size_t count_newlines(const char *buf, size_t len) {
    size_t count = 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] == '\n') {
            count++;
        }
    }
    return count;
}

static char te_char_at(const te_buffer_t *buf, size_t idx) {
    if (idx < buf->gap_start) {
        return buf->data[idx];
    }
    return buf->data[idx + (buf->gap_end - buf->gap_start)];
}

static te_status_t te_ensure_gap(te_buffer_t *buf, size_t needed) {
    size_t gap_size = buf->gap_end - buf->gap_start;
    if (gap_size >= needed) {
        return TE_OK;
    }

    size_t current_len = te_length(buf);
    if (needed > buf->max_bytes - current_len) {
        return TE_ERR_CAPACITY_EXCEEDED;
    }

    size_t new_cap = buf->capacity;
    size_t min_cap = current_len + needed;
    while (new_cap < min_cap) {
        if (new_cap > buf->max_bytes / 2) {
            new_cap = buf->max_bytes;
            break;
        }
        new_cap *= 2;
    }
    if (new_cap < min_cap) {
        new_cap = min_cap;
    }
    if (new_cap > buf->max_bytes) {
        new_cap = buf->max_bytes;
    }

    char *new_data = (char *)malloc(new_cap);
    if (new_data == NULL) {
        return TE_ERR_OOM;
    }

    size_t after_len = buf->capacity - buf->gap_end;
    if (buf->gap_start > 0) {
        memcpy(new_data, buf->data, buf->gap_start);
    }
    if (after_len > 0) {
        memcpy(new_data + (new_cap - after_len), buf->data + buf->gap_end, after_len);
    }

    free(buf->data);
    buf->data = new_data;
    buf->gap_end = new_cap - after_len;
    buf->capacity = new_cap;
    return TE_OK;
}

te_status_t te_init(te_buffer_t *buf, size_t max_bytes, size_t max_lines) {
    if (buf == NULL) {
        return TE_ERR_NULL_ARG;
    }
    if (max_bytes == 0 || max_bytes > (size_t)TE_HARD_MAX_BYTES ||
        max_lines == 0 || max_lines > (size_t)TE_HARD_MAX_LINES) {
        return TE_ERR_INVALID_ARG;
    }

    size_t init_cap = max_bytes < (size_t)TE_INITIAL_CAP ? max_bytes : (size_t)TE_INITIAL_CAP;
    char *mem = (char *)malloc(init_cap);
    if (mem == NULL) {
        return TE_ERR_OOM;
    }

    buf->data = mem;
    buf->capacity = init_cap;
    buf->gap_start = 0;
    buf->gap_end = init_cap;
    buf->max_bytes = max_bytes;
    buf->max_lines = max_lines;
    buf->line_count = 1;
    return TE_OK;
}

void te_destroy(te_buffer_t *buf) {
    if (buf == NULL) {
        return;
    }
    free(buf->data);
    buf->data = NULL;
    buf->capacity = 0;
    buf->gap_start = 0;
    buf->gap_end = 0;
    buf->max_bytes = 0;
    buf->max_lines = 0;
    buf->line_count = 0;
}

size_t te_length(const te_buffer_t *buf) {
    if (buf == NULL || buf->data == NULL) {
        return 0;
    }
    return buf->capacity - (buf->gap_end - buf->gap_start);
}

size_t te_line_count(const te_buffer_t *buf) {
    if (buf == NULL || buf->data == NULL) {
        return 0;
    }
    return buf->line_count;
}

size_t te_cursor(const te_buffer_t *buf) {
    if (buf == NULL || buf->data == NULL) {
        return 0;
    }
    return buf->gap_start;
}

te_status_t te_move_cursor(te_buffer_t *buf, size_t pos) {
    if (buf == NULL || buf->data == NULL) {
        return TE_ERR_NULL_ARG;
    }
    size_t len = te_length(buf);
    if (pos > len) {
        return TE_ERR_OUT_OF_RANGE;
    }

    if (pos < buf->gap_start) {
        size_t delta = buf->gap_start - pos;
        memmove(buf->data + (buf->gap_end - delta), buf->data + pos, delta);
        buf->gap_start -= delta;
        buf->gap_end -= delta;
    } else if (pos > buf->gap_start) {
        size_t delta = pos - buf->gap_start;
        memmove(buf->data + buf->gap_start, buf->data + buf->gap_end, delta);
        buf->gap_start += delta;
        buf->gap_end += delta;
    }
    return TE_OK;
}

te_status_t te_insert(te_buffer_t *buf, const char *text, size_t len) {
    if (buf == NULL || buf->data == NULL || (text == NULL && len > 0)) {
        return TE_ERR_NULL_ARG;
    }
    if (len == 0) {
        return TE_OK;
    }

    size_t current_len = te_length(buf);
    if (len > buf->max_bytes - current_len) {
        return TE_ERR_CAPACITY_EXCEEDED;
    }

    size_t added_lines = count_newlines(text, len);
    if (added_lines > buf->max_lines - buf->line_count) {
        return TE_ERR_CAPACITY_EXCEEDED;
    }

    te_status_t st = te_ensure_gap(buf, len);
    if (st != TE_OK) {
        return st;
    }

    memcpy(buf->data + buf->gap_start, text, len);
    buf->gap_start += len;
    buf->line_count += added_lines;
    return TE_OK;
}

te_status_t te_delete(te_buffer_t *buf, size_t count) {
    if (buf == NULL || buf->data == NULL) {
        return TE_ERR_NULL_ARG;
    }
    size_t after_len = buf->capacity - buf->gap_end;
    if (count > after_len) {
        return TE_ERR_OUT_OF_RANGE;
    }
    if (count == 0) {
        return TE_OK;
    }

    size_t removed_lines = count_newlines(buf->data + buf->gap_end, count);
    buf->gap_end += count;
    if (removed_lines <= buf->line_count - 1) {
        buf->line_count -= removed_lines;
    } else {
        buf->line_count = 1;
    }
    return TE_OK;
}

te_status_t te_get_line(
    const te_buffer_t *buf,
    size_t line_index,
    char *out_buf,
    size_t out_cap,
    size_t *out_len
) {
    if (buf == NULL || buf->data == NULL || out_buf == NULL) {
        return TE_ERR_NULL_ARG;
    }
    if (out_cap == 0) {
        return TE_ERR_INVALID_ARG;
    }
    if (line_index >= buf->line_count) {
        return TE_ERR_OUT_OF_RANGE;
    }

    size_t len = te_length(buf);
    size_t cur_line = 0;
    size_t pos = 0;
    while (pos < len && cur_line < line_index) {
        if (te_char_at(buf, pos) == '\n') {
            cur_line++;
        }
        pos++;
    }

    size_t line_start = pos;
    while (pos < len && te_char_at(buf, pos) != '\n') {
        pos++;
    }
    size_t line_len = pos - line_start;
    if (line_len + 1 > out_cap) {
        return TE_ERR_CAPACITY_EXCEEDED;
    }

    for (size_t i = 0; i < line_len; i++) {
        out_buf[i] = te_char_at(buf, line_start + i);
    }
    out_buf[line_len] = '\0';
    if (out_len != NULL) {
        *out_len = line_len;
    }
    return TE_OK;
}

te_status_t te_find(
    const te_buffer_t *buf,
    const char *needle,
    size_t needle_len,
    size_t start_pos,
    size_t *out_pos
) {
    if (buf == NULL || buf->data == NULL || needle == NULL || out_pos == NULL) {
        return TE_ERR_NULL_ARG;
    }
    if (needle_len == 0) {
        return TE_ERR_INVALID_ARG;
    }

    size_t len = te_length(buf);
    if (start_pos > len) {
        return TE_ERR_OUT_OF_RANGE;
    }
    if (needle_len > len - start_pos) {
        return TE_ERR_NOT_FOUND;
    }

    size_t last = len - needle_len;
    for (size_t i = start_pos; i <= last; i++) {
        size_t j = 0;
        while (j < needle_len && te_char_at(buf, i + j) == needle[j]) {
            j++;
        }
        if (j == needle_len) {
            *out_pos = i;
            return TE_OK;
        }
    }
    return TE_ERR_NOT_FOUND;
}

te_status_t te_validate_rel_path(const char *rel_path, size_t rel_path_len) {
    if (rel_path == NULL) {
        return TE_ERR_NULL_ARG;
    }
    if (rel_path_len == 0) {
        return TE_ERR_PATH_TRAVERSAL;
    }
    if (rel_path_len >= (size_t)TE_MAX_PATH_LEN) {
        return TE_ERR_PATH_TOO_LONG;
    }
    if (rel_path[0] == '/') {
        return TE_ERR_PATH_TRAVERSAL;
    }

    size_t seg_start = 0;
    for (size_t i = 0; i <= rel_path_len; i++) {
        char c = (i < rel_path_len) ? rel_path[i] : '/';
        if (i < rel_path_len) {
            if (c == '\0' || c == '\\' || (unsigned char)c < 0x20U) {
                return TE_ERR_PATH_TRAVERSAL;
            }
        }
        if (c == '/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 2 && rel_path[seg_start] == '.' && rel_path[seg_start + 1] == '.') {
                return TE_ERR_PATH_TRAVERSAL;
            }
            seg_start = i + 1;
        }
    }
    return TE_OK;
}

static te_status_t build_confined_path(
    const char *base_dir,
    const char *rel_path,
    char *out_full,
    size_t out_full_cap,
    char *out_parent,
    size_t out_parent_cap
) {
    if (base_dir == NULL || rel_path == NULL || base_dir[0] == '\0') {
        return TE_ERR_NULL_ARG;
    }

    size_t rel_len = strlen(rel_path);
    te_status_t st = te_validate_rel_path(rel_path, rel_len);
    if (st != TE_OK) {
        return st;
    }

    int n = snprintf(out_full, out_full_cap, "%s/%s", base_dir, rel_path);
    if (n < 0 || (size_t)n >= out_full_cap) {
        return TE_ERR_PATH_TOO_LONG;
    }

    if (out_parent != NULL && out_parent_cap > 0) {
        const char *last_slash = strrchr(out_full, '/');
        if (last_slash == NULL) {
            int pn = snprintf(out_parent, out_parent_cap, ".");
            if (pn < 0 || (size_t)pn >= out_parent_cap) {
                return TE_ERR_PATH_TOO_LONG;
            }
        } else {
            size_t parent_len = (size_t)(last_slash - out_full);
            if (parent_len == 0) {
                parent_len = 1; /* raiz "/" */
            }
            if (parent_len + 1 > out_parent_cap) {
                return TE_ERR_PATH_TOO_LONG;
            }
            memcpy(out_parent, out_full, parent_len);
            out_parent[parent_len] = '\0';
        }
    }
    return TE_OK;
}

static int write_all_fd(int fd, const char *data, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        written += (size_t)n;
    }
    return 0;
}

te_status_t te_save_atomic(
    const te_buffer_t *buf,
    const char *base_dir,
    const char *rel_path,
    int *out_errno
) {
    if (out_errno != NULL) {
        *out_errno = 0;
    }
    if (buf == NULL || buf->data == NULL || base_dir == NULL || rel_path == NULL) {
        return TE_ERR_NULL_ARG;
    }

    char target_path[TE_MAX_PATH_LEN];
    char parent_dir[TE_MAX_PATH_LEN];
    te_status_t st = build_confined_path(
        base_dir, rel_path, target_path, sizeof(target_path), parent_dir, sizeof(parent_dir)
    );
    if (st != TE_OK) {
        return st;
    }

    char tmp_path[TE_MAX_PATH_LEN];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/.te_tmp_XXXXXX", parent_dir);
    if (tn < 0 || (size_t)tn >= sizeof(tmp_path)) {
        return TE_ERR_PATH_TOO_LONG;
    }

    int fd = mkstemp(tmp_path);
    if (fd < 0) {
        int saved_errno = errno;
        if (out_errno != NULL) {
            *out_errno = saved_errno;
        }
        return TE_ERR_IO;
    }

    if (buf->gap_start > 0) {
        if (write_all_fd(fd, buf->data, buf->gap_start) < 0) {
            int saved_errno = errno;
            close(fd);
            unlink(tmp_path);
            if (out_errno != NULL) {
                *out_errno = saved_errno;
            }
            return TE_ERR_IO;
        }
    }

    size_t after_len = buf->capacity - buf->gap_end;
    if (after_len > 0) {
        if (write_all_fd(fd, buf->data + buf->gap_end, after_len) < 0) {
            int saved_errno = errno;
            close(fd);
            unlink(tmp_path);
            if (out_errno != NULL) {
                *out_errno = saved_errno;
            }
            return TE_ERR_IO;
        }
    }

    while (fsync(fd) < 0) {
        if (errno == EINTR) {
            continue;
        }
        int saved_errno = errno;
        close(fd);
        unlink(tmp_path);
        if (out_errno != NULL) {
            *out_errno = saved_errno;
        }
        return TE_ERR_IO;
    }

    if (close(fd) < 0) {
        int saved_errno = errno;
        unlink(tmp_path);
        if (out_errno != NULL) {
            *out_errno = saved_errno;
        }
        return TE_ERR_IO;
    }

    if (rename(tmp_path, target_path) < 0) {
        int saved_errno = errno;
        unlink(tmp_path);
        if (out_errno != NULL) {
            *out_errno = saved_errno;
        }
        return TE_ERR_IO;
    }

    return TE_OK;
}

te_status_t te_load_file(
    te_buffer_t *buf,
    const char *base_dir,
    const char *rel_path,
    int *out_errno
) {
    if (out_errno != NULL) {
        *out_errno = 0;
    }
    if (buf == NULL || buf->data == NULL || base_dir == NULL || rel_path == NULL) {
        return TE_ERR_NULL_ARG;
    }

    char target_path[TE_MAX_PATH_LEN];
    te_status_t st = build_confined_path(
        base_dir, rel_path, target_path, sizeof(target_path), NULL, 0
    );
    if (st != TE_OK) {
        return st;
    }

    int fd;
    do {
        fd = open(target_path, O_RDONLY);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0) {
        int saved_errno = errno;
        if (out_errno != NULL) {
            *out_errno = saved_errno;
        }
        return TE_ERR_IO;
    }

    struct stat sb;
    if (fstat(fd, &sb) < 0) {
        int saved_errno = errno;
        close(fd);
        if (out_errno != NULL) {
            *out_errno = saved_errno;
        }
        return TE_ERR_IO;
    }
    if (sb.st_size < 0 || (uint64_t)sb.st_size > (uint64_t)buf->max_bytes) {
        close(fd);
        return TE_ERR_CAPACITY_EXCEEDED;
    }

    size_t file_size = (size_t)sb.st_size;
    char *tmp = NULL;
    if (file_size > 0) {
        tmp = (char *)malloc(file_size);
        if (tmp == NULL) {
            close(fd);
            return TE_ERR_OOM;
        }
        size_t total_read = 0;
        while (total_read < file_size) {
            ssize_t n = read(fd, tmp + total_read, file_size - total_read);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                int saved_errno = errno;
                free(tmp);
                close(fd);
                if (out_errno != NULL) {
                    *out_errno = saved_errno;
                }
                return TE_ERR_IO;
            }
            if (n == 0) {
                break;
            }
            total_read += (size_t)n;
        }
        file_size = total_read;
    }

    if (close(fd) < 0) {
        int saved_errno = errno;
        free(tmp);
        if (out_errno != NULL) {
            *out_errno = saved_errno;
        }
        return TE_ERR_IO;
    }

    size_t lines = 1 + (tmp != NULL ? count_newlines(tmp, file_size) : 0);
    if (lines > buf->max_lines) {
        free(tmp);
        return TE_ERR_CAPACITY_EXCEEDED;
    }

    /* Reinicia o buffer e insere os dados lidos */
    buf->gap_start = 0;
    buf->gap_end = buf->capacity;
    buf->line_count = 1;

    st = te_insert(buf, tmp != NULL ? tmp : "", file_size);
    free(tmp);
    return st;
}

const char *te_status_str(te_status_t status) {
    switch (status) {
        case TE_OK: return "ok";
        case TE_ERR_NULL_ARG: return "argumento nulo";
        case TE_ERR_INVALID_ARG: return "argumento inválido";
        case TE_ERR_OUT_OF_RANGE: return "índice ou posição fora do intervalo";
        case TE_ERR_CAPACITY_EXCEEDED: return "limite de capacidade de bytes ou linhas excedido";
        case TE_ERR_OOM: return "memória insuficiente";
        case TE_ERR_NOT_FOUND: return "trecho não encontrado";
        case TE_ERR_PATH_TRAVERSAL: return "caminho inválido ou tentativa de path traversal";
        case TE_ERR_PATH_TOO_LONG: return "caminho excede o tamanho máximo";
        case TE_ERR_IO: return "erro de entrada/saída";
    }
    return "erro desconhecido";
}
