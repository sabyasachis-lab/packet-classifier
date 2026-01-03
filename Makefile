# Makefile for PacketClassifier

# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -g -O2
INCLUDES = -Isrc
LDFLAGS = 

# Directories
SRCDIR = src
OBJDIR = obj
BINDIR = .
TESTDIR = tests

# Target executable
TARGET = packet_classifier_test

# Source files
SOURCES = $(wildcard $(SRCDIR)/*.c)
OBJECTS = $(SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)

# Test files
TEST_SOURCES = $(wildcard $(TESTDIR)/*.c)
TEST_OBJECTS = $(TEST_SOURCES:$(TESTDIR)/%.c=$(OBJDIR)/test_%.o)

# Default target
all: $(TARGET)

# Create target executable (test program)
$(TARGET): $(OBJECTS) $(TEST_OBJECTS) | $(BINDIR)
	$(CC) $(OBJECTS) $(TEST_OBJECTS) -o $(BINDIR)/$(TARGET) $(LDFLAGS)
	@echo "Build complete: $(TARGET)"

# Compile source files to object files
$(OBJDIR)/%.o: $(SRCDIR)/%.c | $(OBJDIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Compile test files to object files
$(OBJDIR)/test_%.o: $(TESTDIR)/%.c | $(OBJDIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Create directories if they don't exist
$(OBJDIR):
	mkdir -p $(OBJDIR)

$(BINDIR):
	mkdir -p $(BINDIR)

# Clean up build artifacts
clean:
	rm -rf $(OBJDIR)
	rm -f $(TARGET)
	@echo "Clean complete"

# Rebuild everything
rebuild: clean all

# Run tests
test: $(TARGET)
	./$(TARGET)

# Debug build with extra flags
debug: CFLAGS += -DDEBUG -O0 -ggdb3
debug: clean $(TARGET)

# Release build with optimization
release: CFLAGS += -O3 -DNDEBUG -march=native
release: clean $(TARGET)

# Profile build
profile: CFLAGS += -pg -O2
profile: LDFLAGS += -pg
profile: clean $(TARGET)

# Static analysis
analyze:
	cppcheck --enable=all --std=c99 $(SRCDIR)/ $(TESTDIR)/

# Show help
help:
	@echo "Available targets:"
	@echo "  all      - Build the packet classifier (default)"
	@echo "  clean    - Remove build artifacts"
	@echo "  rebuild  - Clean and build"
	@echo "  test     - Build and run tests"
	@echo "  debug    - Build with debug flags"
	@echo "  release  - Build optimized release version"
	@echo "  profile  - Build with profiling support"
	@echo "  analyze  - Run static analysis"
	@echo "  help     - Show this help message"

# Declare phony targets
.PHONY: all clean rebuild test debug release profile analyze help

# Show variables (for debugging makefile)
print-%:
	@echo $* = $($*)