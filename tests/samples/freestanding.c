typedef unsigned long usize;
struct Pair { int left; int right; };
volatile int global_total;
const char message[] = "Binary Studio freestanding ELF";
int values[] = {2, 5, 9, 17};
__attribute__((noinline)) int choose(int n) {
  switch (n & 7) {
    case 0: return n + 11; case 1: return n * 3;
    case 2: return n - 7; case 3: return n ^ 29;
    case 4: return n * n; case 5: return n + 61;
    case 6: return n / 3; default: return n - 43;
  }
}
int (*volatile selected)(int) = choose;
__attribute__((noinline)) int sum_values(int *data, usize count, struct Pair pair) {
  int sum = pair.left;
  for (usize i = 0; i < count; ++i) { if (data[i] > pair.right) sum += choose(data[i]); else sum -= data[i]; }
  return sum;
}
__attribute__((noinline)) int entry(void) {
  struct Pair pair = {1, 4};
  global_total = sum_values(values, 4, pair) + selected(message[0]);
  return global_total;
}
