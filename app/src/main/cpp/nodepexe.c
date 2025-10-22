#include <stdio.h>

int main() {
  fprintf(stdout, "%s %s in stdout!", "Hello", "World");
  fprintf(stderr, "%s %s in stderr!", "Hello", "World");
  return 0;
}