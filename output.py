import os

def format_result(result):
    if result.version != "unknown":
        return f"Port {result.port}/{result.protocol}: {result.state} ({result.service}, {result.version})"
    return f"Port {result.port}/{result.protocol}: {result.state} ({result.service})"

def print_results(results, target_ip):
    print(f"Scan results for {target_ip}:")
    for result in results:
        print(format_result(result))

def save_results(results, target_ip, filename, os_guess="Unknown"):
    if os.path.exists(filename):
        name, ext = os.path.splitext(filename)
        counter = 1
        while os.path.exists(f"{name}{counter}{ext}"):
            counter += 1
        filename = f"{name}{counter}{ext}"
    
    with open(filename, 'w') as file:
        file.write(f"Scan results for {target_ip}:\n")
        for result in results:
            file.write(format_result(result) + "\n")
        file.write(f"\nOS Guess: {os_guess}\n")
            