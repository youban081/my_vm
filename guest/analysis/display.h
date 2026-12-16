// The guest owns the canvas. Only complete RGB332 frames and restricted
// device reports cross the two PIO ports, never a host pointer or path.
#include <linux/fb.h>
#include <linux/uinput.h>
#include <sys/io.h>

enum { WIDTH = 160, HEIGHT = 96, PIXELS = WIDTH * HEIGHT, VIDEO = 0x510, INPUT = 0x514 };
static unsigned char canvas[PIXELS], screen[PIXELS];
static const unsigned short keys[] = {BTN_LEFT, KEY_LEFT, KEY_RIGHT, KEY_UP, KEY_DOWN, KEY_SPACE, KEY_C};

static int framebuffer(int devices) {
    int fb = openat(devices, "fb0", O_RDWR | O_CLOEXEC);
    require(fb >= 0);
    struct fb_var_screeninfo mode;
    require(ioctl(fb, FBIOGET_VSCREENINFO, &mode) == 0);
    mode.xres = mode.xres_virtual = WIDTH;
    mode.yres = mode.yres_virtual = HEIGHT;
    mode.bits_per_pixel = 8;
    mode.activate = FB_ACTIVATE_NOW;
    require(ioctl(fb, FBIOPUT_VSCREENINFO, &mode) == 0);
    struct fb_fix_screeninfo info;
    require(ioctl(fb, FBIOGET_FSCREENINFO, &info) == 0 && info.line_length == WIDTH &&
            mode.xres == WIDTH && mode.yres == HEIGHT && mode.bits_per_pixel == 8);
    unsigned short r[256], g[256], b[256];
    for (unsigned i = 0; i < 256; ++i) {
        r[i] = (unsigned short)((i >> 5) * 65535 / 7);
        g[i] = (unsigned short)(((i >> 2) & 7) * 65535 / 7);
        b[i] = (unsigned short)((i & 3) * 65535 / 3);
    }
    struct fb_cmap map = {.len = 256, .red = r, .green = g, .blue = b};
    require(ioctl(fb, FBIOPUTCMAP, &map) == 0);
    return fb;
}

static int input_device(int devices) {
    int ui = openat(devices, "uinput", O_WRONLY | O_CLOEXEC);
    require(ui >= 0);
    require(ioctl(ui, UI_SET_EVBIT, EV_KEY) == 0 && ioctl(ui, UI_SET_EVBIT, EV_ABS) == 0);
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; ++i)
        require(ioctl(ui, UI_SET_KEYBIT, keys[i]) == 0);
    struct uinput_abs_setup axis = {.code = ABS_X, .absinfo.maximum = WIDTH - 1};
    require(ioctl(ui, UI_ABS_SETUP, &axis) == 0);
    axis.code = ABS_Y;
    axis.absinfo.maximum = HEIGHT - 1;
    require(ioctl(ui, UI_ABS_SETUP, &axis) == 0);
    struct uinput_setup setup = {.id.bustype = BUS_VIRTUAL, .name = "VM canvas"};
    require(ioctl(ui, UI_DEV_SETUP, &setup) == 0 && ioctl(ui, UI_DEV_CREATE) == 0);
    return ui;
}

static void emit(int ui, unsigned short type, unsigned short code, int value) {
    struct input_event ev = {.type = type, .code = code, .value = value};
    require(write(ui, &ev, sizeof ev) == sizeof ev);
}

static void inject(int ui, unsigned packet) {
    unsigned a = (packet >> 8) & 255, b = (packet >> 16) & 255;
    unsigned short key;
    if ((packet & 255) == 1) {
        require(packet >> 24 == 0 && a < WIDTH && b < HEIGHT);
        emit(ui, EV_ABS, ABS_X, (int)a);
        emit(ui, EV_ABS, ABS_Y, (int)b);
        key = BTN_LEFT;
    } else {
        require((packet & 255) == 2 && packet >> 16 == 0 && a >= 1 && a <= 6);
        key = keys[a];
    }
    emit(ui, EV_KEY, key, 1);
    emit(ui, EV_SYN, SYN_REPORT, 0);
    emit(ui, EV_KEY, key, 0);
    emit(ui, EV_SYN, SYN_REPORT, 0);
}

static void pixel(unsigned char *dest, int x, int y, unsigned char color) {
    if ((unsigned)x < WIDTH && (unsigned)y < HEIGHT) dest[y * WIDTH + x] = color;
}

static void sky(void) {
    for (int y = 0; y < HEIGHT; ++y) {
        for (int x = 0; x < WIDTH; ++x) {
            unsigned char c = y < 24 ? 0x05 : y < 48 ? 0x0a : y < 60 ? 0x2e : 0x53;
            if ((x-122)*(x-122)+(y-25)*(y-25) < 121) c = 0xfd;
            int ridge = (x + 21) % 68 - 34;
            int hill = x % 84 - 42;
            if (y > 51 + (ridge < 0 ? -ridge : ridge) / 2) c = 0x2a;
            if (y > 60 + (hill < 0 ? -hill : hill) / 2) c = 0x05;
            if (y > 76) c = (y % 4 == 0 && (x + y * 7) % 25 < 10) ? 0x57 : 0x11;
            pixel(canvas, x, y, c);
        }
    }
}

static void star(int x, int y) {
    for (int i = -3; i <= 3; ++i) {
        pixel(canvas, x+i, y, 0xfd);
        pixel(canvas, x, y+i, 0xfd);
    }
    pixel(canvas, x, y, 0xff);
}

static int clamp(int v, int limit) { return v < 0 ? 0 : v >= limit ? limit - 1 : v; }

static void consume(int ev, int *x, int *y) {
    struct input_event events[12];
    ssize_t n = read(ev, events, sizeof events);
    require(n > 0 && (size_t)n % sizeof events[0] == 0);
    unsigned short key = 0;
    int reports = 0;
    for (size_t i = 0; i < (size_t)n / sizeof events[0]; ++i) {
        const struct input_event *e = &events[i];
        if (e->type == EV_KEY && e->value == 1) key = e->code;
        if (e->type == EV_SYN && e->code == SYN_REPORT) reports++;
    }
    require(reports == 2);
    switch (key) {
    case BTN_LEFT: {
        // The input core coalesces repeated axis values. Query both axes.
        struct input_absinfo axis;
        require(ioctl(ev, EVIOCGABS(ABS_X), &axis) == 0);
        *x = clamp(axis.value, WIDTH);
        require(ioctl(ev, EVIOCGABS(ABS_Y), &axis) == 0);
        *y = clamp(axis.value, HEIGHT);
        star(*x, *y);
        break;
    }
    case KEY_LEFT:  *x = clamp(*x - 4, WIDTH); break;
    case KEY_RIGHT: *x = clamp(*x + 4, WIDTH); break;
    case KEY_UP:    *y = clamp(*y - 4, HEIGHT); break;
    case KEY_DOWN:  *y = clamp(*y + 4, HEIGHT); break;
    case KEY_SPACE: star(*x, *y); break;
    case KEY_C:     sky(); break;
    default: require(0);
    }
}

static void display(int devices) {
    int fb = framebuffer(devices), ui = input_device(devices);
    int ev = openat(devices, "input/event0", O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    require(ev >= 0);
    char name[32] = {0};
    require(ioctl(ev, EVIOCGNAME(sizeof name), name) > 0 && !strcmp(name, "VM canvas"));
    require(ioperm(VIDEO, 8, 1) == 0);
    int x = 80, y = 48;
    sky();
    for (;;) {
        memcpy(screen, canvas, PIXELS);
        for (int i = 4; i <= 6; ++i) {
            pixel(screen, x-i, y, 0xff);
            pixel(screen, x+i, y, 0xff);
            pixel(screen, x, y-i, 0xff);
            pixel(screen, x, y+i, 0xff);
        }
        require(pwrite(fb, screen, PIXELS, 0) == PIXELS);
        require(pread(fb, screen, PIXELS, 0) == PIXELS);
        outsl(VIDEO, screen, PIXELS / 4);
        unsigned packet = inl(INPUT);
        if (packet == 3) break;
        inject(ui, packet);
        consume(ev, &x, &y);
    }
    require(ioperm(VIDEO, 8, 0) == 0 && ioctl(ui, UI_DEV_DESTROY) == 0);
    require(close(ev) == 0 && close(ui) == 0 && close(fb) == 0);
}
