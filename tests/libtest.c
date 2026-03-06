#include <stdio.h>

int add(int a, int b) { return a + b; }

void increment(int* value) {
    if (value) { (*value)++; }
}

const char* make_greet(const char* name) {
    static char buffer[128];
    if (!name || name[0] == '\0') {
        snprintf(buffer, sizeof(buffer), "Hello, stranger!");
    } else {
        snprintf(buffer, sizeof(buffer), "Hello, %s!", name);
    }
    return buffer;
}

void greet(const char* name) { printf("%s\n", make_greet(name)); }

void say_hello(void) { printf("Hello from the dynamic library!\n"); }

float square(float x) { return x * x; }