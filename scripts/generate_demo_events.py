#!/usr/bin/env python3
"""
FileGuardian Demo Event Generator
Performs safe filesystem operations in ~/FileGuardianDemo/ to test monitoring:
- CREATE
- READ
- WRITE/MODIFY
- RENAME
- PERMISSION CHANGE (chmod)
- REPEATED ACCESS
- PROTECTED FILE VIOLATION / DELETE
"""
import os
import sys
import time
import stat
import logging

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

logger = logging.getLogger("demo_generator")
logging.basicConfig(level=logging.INFO, format="[DEMO] %(message)s")


def run_demo(target_dir: str = None):
    demo_dir = target_dir or config.DEMO_DIR
    os.makedirs(demo_dir, exist_ok=True)
    logger.info("Starting safe demo event generation in: %s", demo_dir)

    test_file = os.path.join(demo_dir, "test_document.txt")
    renamed_file = os.path.join(demo_dir, "renamed_document.txt")
    protected_file = os.path.join(demo_dir, "secret_key.pem")

    # 1. CREATE
    logger.info("1. Creating test file: %s", test_file)
    with open(test_file, "w") as f:
        f.write("Initial content for FileGuardian demo.\n")
    time.sleep(1)

    # 2. READ & WRITE/MODIFY
    logger.info("2. Modifying test file...")
    with open(test_file, "a") as f:
        f.write("Appended log entry at timestamp {}\n".format(time.time()))
    time.sleep(1)

    logger.info("3. Reading test file...")
    with open(test_file, "r") as f:
        _ = f.read()
    time.sleep(1)

    # 3. RENAME
    logger.info("4. Renaming file to: %s", renamed_file)
    if os.path.exists(renamed_file):
        os.remove(renamed_file)
    os.rename(test_file, renamed_file)
    time.sleep(1)

    # 4. PERMISSION CHANGE (chmod)
    logger.info("5. Changing file permissions (chmod 0600)...")
    os.chmod(renamed_file, stat.S_IRUSR | stat.S_IWUSR)
    time.sleep(1)

    # Restore 0644
    os.chmod(renamed_file, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    time.sleep(1)

    # 5. REPEATED ACCESS
    logger.info("6. Triggering repeated access threshold...")
    for i in range(12):
        with open(renamed_file, "a") as f:
            f.write(f"Burst line {i}\n")
        time.sleep(0.05)
    time.sleep(1)

    # 6. SENSITIVE EXTENSION / PROTECTED FILE VIOLATION
    logger.info("7. Creating protected file (.pem extension): %s", protected_file)
    config.PROTECTED_FILES.append(protected_file)
    with open(protected_file, "w") as f:
        f.write("-----BEGIN PRIVATE KEY-----\nFAKE_KEY\n-----END PRIVATE KEY-----\n")
    time.sleep(1)

    # 7. PROTECTED FILE DELETE
    logger.info("8. Deleting protected file...")
    os.remove(protected_file)
    time.sleep(1)

    # Clean up test file
    if os.path.exists(renamed_file):
        os.remove(renamed_file)

    logger.info("Demo event generation completed successfully.")


if __name__ == "__main__":
    run_demo()
