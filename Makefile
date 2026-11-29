CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11 -g -Iinclude
SRC     = src/main.c src/parser.c src/detector.c
OBJ     = $(SRC:.c=.o)
TARGET  = mini-ids

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^

src/%.o: src/%.c include/ids.h
	$(CC) $(CFLAGS) -c $< -o $@

demo: $(TARGET)
	./$(TARGET) logs/auth_demo.log || true

clean:
	rm -f $(OBJ) $(TARGET)

.PHONY: all demo clean
