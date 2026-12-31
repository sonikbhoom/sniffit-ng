#include "sniffit_ng/theme.h"

#include <string.h>

/* Terminal default colours, so only the attributes apply. */
#define PLAIN(attributes) {-1, -1, -1, -1, (attributes)}

/* To add a theme, add one entry here and its name to SN_THEME_NAMES. */
static const struct sn_theme themes[] = {
    {
        .name = "simple",
        .styles = {
            [SN_ROLE_TEXT] = PLAIN(A_NORMAL),
            [SN_ROLE_TITLE] = PLAIN(A_BOLD),
            [SN_ROLE_TITLE_LOCAL] = {65, -1, COLOR_GREEN, -1, A_NORMAL},
            [SN_ROLE_HEADER] = PLAIN(A_NORMAL),
            [SN_ROLE_HEADING] = PLAIN(A_BOLD),
            [SN_ROLE_RULE] = PLAIN(A_NORMAL),
            [SN_ROLE_SELECTED] = PLAIN(A_REVERSE),
            [SN_ROLE_FOOTER] = PLAIN(A_REVERSE),
            [SN_ROLE_MUTED] = PLAIN(A_DIM),
            [SN_ROLE_PRIORITY] = {131, -1, COLOR_RED, -1, A_NORMAL},
            [SN_ROLE_LOCAL] = {65, -1, COLOR_GREEN, -1, A_NORMAL},
            [SN_ROLE_HOST_LOCAL] = {COLOR_GREEN, -1, COLOR_GREEN, -1, A_NORMAL},
            [SN_ROLE_BASELINE] = {COLOR_YELLOW, -1, COLOR_YELLOW, -1, A_NORMAL},
            [SN_ROLE_SCANNER] = {COLOR_CYAN, -1, COLOR_CYAN, -1, A_NORMAL},
            [SN_ROLE_ENABLED] = {65, -1, COLOR_GREEN, -1, A_NORMAL},
            [SN_ROLE_DISABLED] = {131, -1, COLOR_RED, -1, A_NORMAL},
        },
    },
    {
        /* Light pastels with solid blocks in place of line art. */
        .name = "cool",
        .block_borders = true,
        .full_width_bars = true,
        .styles = {
            [SN_ROLE_TEXT] = {238, 255, COLOR_BLACK, COLOR_WHITE, A_NORMAL},
            [SN_ROLE_TITLE] = {231, 67, COLOR_WHITE, COLOR_BLUE, A_BOLD},
            [SN_ROLE_TITLE_LOCAL] = {229, 67, COLOR_YELLOW, COLOR_BLUE, A_BOLD},
            [SN_ROLE_HEADER] = {24, 189, COLOR_BLUE, COLOR_WHITE, A_BOLD},
            [SN_ROLE_HEADING] = {25, 255, COLOR_BLUE, COLOR_WHITE, A_BOLD},
            [SN_ROLE_RULE] = {153, 153, COLOR_CYAN, COLOR_CYAN, A_NORMAL},
            [SN_ROLE_SELECTED] = {16, 117, COLOR_BLACK, COLOR_CYAN, A_BOLD},
            [SN_ROLE_FOOTER] = {231, 67, COLOR_WHITE, COLOR_BLUE, A_NORMAL},
            [SN_ROLE_MUTED] = {244, 255, COLOR_BLACK, COLOR_WHITE, A_NORMAL},
            [SN_ROLE_PRIORITY] = {160, 255, COLOR_RED, COLOR_WHITE, A_BOLD},
            [SN_ROLE_LOCAL] = {29, 255, COLOR_GREEN, COLOR_WHITE, A_BOLD},
            [SN_ROLE_HOST_LOCAL] = {29, 255, COLOR_GREEN, COLOR_WHITE, A_BOLD},
            [SN_ROLE_BASELINE] = {130, 255, COLOR_MAGENTA, COLOR_WHITE, A_NORMAL},
            [SN_ROLE_SCANNER] = {31, 255, COLOR_BLUE, COLOR_WHITE, A_NORMAL},
            [SN_ROLE_ENABLED] = {29, 255, COLOR_GREEN, COLOR_WHITE, A_BOLD},
            [SN_ROLE_DISABLED] = {167, 255, COLOR_RED, COLOR_WHITE, A_NORMAL},
        },
    },
    {
        /* Green on black; local addresses stand out by being bright and bold. */
        .name = "neo",
        .styles = {
            [SN_ROLE_TEXT] = {34, 16, COLOR_GREEN, COLOR_BLACK, A_NORMAL},
            [SN_ROLE_TITLE] = {46, 16, COLOR_GREEN, COLOR_BLACK, A_BOLD},
            [SN_ROLE_TITLE_LOCAL] = {120, 16, COLOR_GREEN, COLOR_BLACK, A_BOLD | A_UNDERLINE},
            [SN_ROLE_HEADER] = {40, 16, COLOR_GREEN, COLOR_BLACK, A_BOLD},
            [SN_ROLE_HEADING] = {46, 16, COLOR_GREEN, COLOR_BLACK, A_BOLD},
            [SN_ROLE_RULE] = {28, 16, COLOR_GREEN, COLOR_BLACK, A_NORMAL},
            [SN_ROLE_SELECTED] = {16, 40, COLOR_BLACK, COLOR_GREEN, A_BOLD},
            [SN_ROLE_FOOTER] = {16, 34, COLOR_BLACK, COLOR_GREEN, A_NORMAL},
            [SN_ROLE_MUTED] = {28, 16, COLOR_GREEN, COLOR_BLACK, A_NORMAL},
            [SN_ROLE_PRIORITY] = {196, 16, COLOR_RED, COLOR_BLACK, A_BOLD},
            [SN_ROLE_LOCAL] = {120, 16, COLOR_GREEN, COLOR_BLACK, A_BOLD},
            [SN_ROLE_HOST_LOCAL] = {120, 16, COLOR_GREEN, COLOR_BLACK, A_BOLD},
            [SN_ROLE_BASELINE] = {148, 16, COLOR_YELLOW, COLOR_BLACK, A_NORMAL},
            [SN_ROLE_SCANNER] = {49, 16, COLOR_CYAN, COLOR_BLACK, A_NORMAL},
            [SN_ROLE_ENABLED] = {120, 16, COLOR_GREEN, COLOR_BLACK, A_BOLD},
            [SN_ROLE_DISABLED] = {28, 16, COLOR_GREEN, COLOR_BLACK, A_NORMAL},
        },
    },
    {
        /* Pink, light blue, white and yellow on deep plum. */
        .name = "unicorn",
        .full_width_bars = true,
        .styles = {
            [SN_ROLE_TEXT] = {231, 53, COLOR_WHITE, COLOR_MAGENTA, A_NORMAL},
            [SN_ROLE_TITLE] = {53, 218, COLOR_MAGENTA, COLOR_WHITE, A_BOLD},
            [SN_ROLE_TITLE_LOCAL] = {25, 218, COLOR_BLUE, COLOR_WHITE, A_BOLD},
            [SN_ROLE_HEADER] = {117, 53, COLOR_CYAN, COLOR_MAGENTA, A_BOLD},
            [SN_ROLE_HEADING] = {218, 53, COLOR_YELLOW, COLOR_MAGENTA, A_BOLD},
            [SN_ROLE_RULE] = {213, 53, COLOR_CYAN, COLOR_MAGENTA, A_BOLD},
            [SN_ROLE_SELECTED] = {53, 159, COLOR_BLACK, COLOR_CYAN, A_BOLD},
            [SN_ROLE_FOOTER] = {53, 218, COLOR_MAGENTA, COLOR_WHITE, A_BOLD},
            [SN_ROLE_MUTED] = {183, 53, COLOR_WHITE, COLOR_MAGENTA, A_NORMAL},
            [SN_ROLE_PRIORITY] = {228, 53, COLOR_YELLOW, COLOR_MAGENTA, A_BOLD},
            [SN_ROLE_LOCAL] = {117, 53, COLOR_CYAN, COLOR_MAGENTA, A_BOLD},
            [SN_ROLE_HOST_LOCAL] = {117, 53, COLOR_CYAN, COLOR_MAGENTA, A_BOLD},
            [SN_ROLE_BASELINE] = {183, 53, COLOR_WHITE, COLOR_MAGENTA, A_NORMAL},
            [SN_ROLE_SCANNER] = {159, 53, COLOR_CYAN, COLOR_MAGENTA, A_NORMAL},
            [SN_ROLE_ENABLED] = {159, 53, COLOR_CYAN, COLOR_MAGENTA, A_BOLD},
            [SN_ROLE_DISABLED] = {218, 53, COLOR_WHITE, COLOR_MAGENTA, A_NORMAL},
        },
    },
};

static const struct sn_theme *active = &themes[0];
static bool colors_ready;

const struct sn_theme *sn_theme_at(size_t index)
{
    return index < sizeof(themes) / sizeof(themes[0]) ? &themes[index] : NULL;
}

const struct sn_theme *sn_theme_find(const char *name)
{
    for (size_t index = 0U; name != NULL && sn_theme_at(index) != NULL; ++index) {
        if (strcmp(themes[index].name, name) == 0) {
            return &themes[index];
        }
    }
    return NULL;
}

void sn_theme_select(const struct sn_theme *theme)
{
    active = theme != NULL ? theme : &themes[0];
}

bool sn_theme_start(void)
{
    bool has_default_colors;

    colors_ready = false;
    if (!has_colors() || start_color() == ERR || COLOR_PAIRS <= SN_ROLE_COUNT) {
        return false;
    }
    has_default_colors = use_default_colors() != ERR;
    for (int role = 0; role < SN_ROLE_COUNT; ++role) {
        const struct sn_theme_style *style = &active->styles[role];
        short foreground = COLORS >= 256 ? style->fg : style->fg8;
        short background = COLORS >= 256 ? style->bg : style->bg8;

        if (!has_default_colors) {
            foreground = foreground < 0 ? COLOR_WHITE : foreground;
            background = background < 0 ? COLOR_BLACK : background;
        }
        if (init_pair((short)(role + 1), foreground, background) == ERR) {
            return false;
        }
    }
    colors_ready = true;
    return true;
}

attr_t sn_theme_attr(enum sn_theme_role role)
{
    const struct sn_theme_style *style = &active->styles[role];

    if (!colors_ready || (style->fg < 0 && style->bg < 0)) {
        return style->attributes;
    }
    return style->attributes | (attr_t)COLOR_PAIR((int)role + 1);
}

void sn_theme_background(WINDOW *window)
{
    (void)wbkgd(window, (chtype)' ' | sn_theme_attr(SN_ROLE_TEXT));
}

void sn_theme_rule(WINDOW *window, int row, int column, int width)
{
    chtype line = active->block_borders && colors_ready ? (chtype)' ' : ACS_HLINE;

    (void)mvwhline(window, row, column, line | sn_theme_attr(SN_ROLE_RULE), width);
}

void sn_theme_box(WINDOW *window)
{
    chtype style = sn_theme_attr(SN_ROLE_RULE);

    if (active->block_borders && colors_ready) {
        chtype block = (chtype)' ' | style;

        (void)wborder(window, block, block, block, block, block, block, block, block);
        return;
    }
    (void)wborder(window, ACS_VLINE | style, ACS_VLINE | style,
                  ACS_HLINE | style, ACS_HLINE | style,
                  ACS_ULCORNER | style, ACS_URCORNER | style,
                  ACS_LLCORNER | style, ACS_LRCORNER | style);
}

void sn_theme_end_line(WINDOW *window, attr_t attributes)
{
    if (active->full_width_bars && colors_ready) {
        int width = getmaxx(window) - getcurx(window);

        if (width > 0) {
            (void)whline(window, (chtype)' ' | attributes, width);
        }
    } else {
        (void)wclrtoeol(window);
    }
}
