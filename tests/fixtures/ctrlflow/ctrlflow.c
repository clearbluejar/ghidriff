// Control-flow-only change fixture. Each variant changes where execution goes, not what the instructions do:
// sizes and reference counts stay the same, so the default triage never diffs these pairs.
//   same      no change                                              control: must report nothing
//   order     the bounds check moved after the write it guards       (source: compiler reorders blocks)
//   calls     the two privilege calls in drop() in the other order   (source)
//   jump      base with one bounds-check branch retargeted to the write (byte edit, build.sh)
//   callswap  base with the two call targets in drop() swapped        (byte edit, build.sh)
//   *.strip   stripped copies: the callees lose their names
#include <stdio.h>
#include <stdlib.h>

static char board[8][8];
static int user, group;

__attribute__((noinline)) static int set_group(int g) {
    if (g < 0) return -1;
    group = g;
    return 0;
}

__attribute__((noinline)) static int set_user(int u) {
    if (u < 0) return -1;
    user = u;
    return 0;
}

// drop group privileges before user privileges
__attribute__((noinline)) int drop(int u, int g) {
#ifdef USER_FIRST
    if (set_user(u)) return -1;
    if (set_group(g)) return -1;
#else
    if (set_group(g)) return -1;
    if (set_user(u)) return -1;
#endif
    return 0;
}

// place a piece after checking the square is on the board
__attribute__((noinline)) int place(int x, int y, char piece) {
#ifdef WRITE_FIRST
    board[x & 0xff][y & 0xff] = piece;
    if (x < 0 || x > 7 || y < 0 || y > 7) return 0;
#else
    if (x < 0 || x > 7 || y < 0 || y > 7) return 0;
    board[x & 0xff][y & 0xff] = piece;
#endif
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    if (drop(atoi(argv[1]), atoi(argv[2]))) return 1;
    return place(atoi(argv[3]), argc, argv[0][0]) ? 0 : 3;
}
