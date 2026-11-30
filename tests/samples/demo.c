#include <stdio.h>
#include <stddef.h>
static const char greeting[] = "Binary Studio analysis sample";
#if defined(__clang__) || defined(__GNUC__)
#define NOINLINE __attribute__((noinline))
#else
#define NOINLINE
#endif
NOINLINE int sum_selected(const int *values, size_t length, int threshold) {
  int total = 0;
  for (size_t i = 0; i < length; ++i) {
    if (values[i] > threshold) total += values[i];
    else total -= values[i];
  }
  return total;
}
NOINLINE void print_result(int value) { printf("%s: %d\\n", greeting, value); }
int main(int argc, char **argv) {
  const int values[] = {3, 8, 13, 21, 34};
  const int result = sum_selected(values, sizeof(values) / sizeof(values[0]), argc);
  print_result(result);
  return argv == NULL;
}
