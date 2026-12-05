
#include "detector.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <dirent.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>

#define MAX_FILE_SIZE (1024 * 1024)

/* Function 1: Calculate Shannon entropy */
double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t frequency[256] = {0};
    double entropy = 0.0;

    for (size_t i = 0; i < len; i++)
    {
        frequency[buf[i]]++;
    }

    for (int i = 0; i < 256; i++)
    {
        if (frequency[i] > 0)
        {
            double probability =
                (double)frequency[i] / len;

            entropy -= probability * log2(probability);
        }
    }

    return entropy;
}

/* Helper function: Safely calculate file entropy */
static int file_entropy(const char *path, double *entropy)
{
    struct stat info;

    if (path == NULL || entropy == NULL)
        return -1;

    if (lstat(path, &info) != 0)
        return -1;

    if (!S_ISREG(info.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);

    if (fd == -1)
        return -1;

    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode))
    {
        close(fd);
        return -1;
    }

    uint8_t *buffer = malloc(MAX_FILE_SIZE);

    if (buffer == NULL)
    {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < MAX_FILE_SIZE)
    {
        ssize_t bytes = read(fd, buffer + total,
                             MAX_FILE_SIZE - total);

        if (bytes < 0)
        {
            if (errno == EINTR)
                continue;

            free(buffer);
            close(fd);
            return -1;
        }

        if (bytes == 0)
            break;

        total += (size_t)bytes;
    }

    *entropy = shannon_entropy(buffer, total);

    free(buffer);
    close(fd);

    return total == 0 ? 0 : 1;
}

/* Function 2: Check whether a file has high entropy */
int looks_encrypted(const char *path, double threshold)
{
    double entropy = 0.0;
    int result = file_entropy(path, &entropy);

    if (result <= 0)
        return result;

    return entropy >= threshold ? 1 : 0;
}

/* Helper function: Build a complete file path */
static char *build_path(const char *dir, const char *name)
{
    size_t dir_length = strlen(dir);
    size_t name_length = strlen(name);

    int separator = dir_length > 0 &&
                    dir[dir_length - 1] != '/';

    if (dir_length > SIZE_MAX - name_length - 2)
        return NULL;

    size_t length = dir_length + name_length
                    + separator + 1;

    char *path = malloc(length);

    if (path == NULL)
        return NULL;

    snprintf(path, length, "%s%s%s",
             dir, separator ? "/" : "", name);

    return path;
}

/* Function 3: Scan a directory for high-entropy files */
size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

    if (fd == -1)
        return 0;

    DIR *directory = fdopendir(fd);

    if (directory == NULL)
    {
        close(fd);
        return 0;
    }

    struct dirent *entry;
    size_t count = 0;

    while (count < max &&
           (entry = readdir(directory)) != NULL)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
        {
            continue;
        }

        char *path = build_path(dir, entry->d_name);

        if (path == NULL)
            continue;

        if (looks_encrypted(path, threshold) == 1)
        {
            flagged[count] = path;
            count++;
        }
        else
        {
            free(path);
        }
    }

    closedir(directory);

    return count;
}


/* Bonus: Detect multiple entropy changes in a directory */

int detect_entropy_changes(const double *before,
                           const double *after,
                           size_t count,
                           double elapsed_seconds)
{
    const double low_threshold = 5.0;
    const double high_threshold = 7.5;
    const double time_window = 10.0;
    const size_t minimum_changes = 3;

    if (before == NULL || after == NULL)
        return 0;

    if (!isfinite(elapsed_seconds) ||
       elapsed_seconds < 0 ||
       elapsed_seconds > time_window)
       return 0;

    size_t changed = 0;

    for (size_t i = 0; i < count; i++)
    {
        if (before[i] <= low_threshold &&
            after[i] >= high_threshold)
        {
            changed++;
        }

        if (changed >= minimum_changes)
            return 1;
    }

    return 0;
}

/* Bonus: Monitor a directory for entropy changes */
int monitor_directory(const char *dir)
{
    if (dir == NULL)
        return -1;

    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

    if (fd == -1)
        return -1;

    DIR *directory = fdopendir(fd);

    if (directory == NULL)
    {
        close(fd);
        return -1;
    }

    enum { LIMIT = 1024 };

    char *paths[LIMIT];
    double before[LIMIT];
    double after[LIMIT];

    size_t count = 0;
    struct dirent *entry;
    struct timespec start, end;

    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
    {
        closedir(directory);
        return -1;
    }

    while (count < LIMIT &&
           (entry = readdir(directory)) != NULL)
    {
        char *path = build_path(dir, entry->d_name);

        if (path == NULL)
            continue;

        double entropy;

        if (file_entropy(path, &entropy) == 1)
        {
            paths[count] = path;
            before[count] = entropy;
            count++;
        }
        else
        {
            free(path);
        }
    }

    closedir(directory);

    sleep(5);

    for (size_t i = 0; i < count; i++)
    {
        double entropy;

        if (file_entropy(paths[i], &entropy) == 1)
            after[i] = entropy;
        else
            after[i] = -1.0;

        free(paths[i]);
    }

    if (clock_gettime(CLOCK_MONOTONIC, &end) != 0)
        return -1;

    double elapsed =
        (double)(end.tv_sec - start.tv_sec) +
        (end.tv_nsec - start.tv_nsec) / 1000000000.0;

    return detect_entropy_changes(before, after,
                                  count, elapsed);
}