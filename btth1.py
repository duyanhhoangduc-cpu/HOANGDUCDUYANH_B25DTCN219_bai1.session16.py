raw_logs = []
processed_logs = []


def clean_logs(log_text):
    """
    Làm sạch dữ liệu log:
    - Loại bỏ ký tự đặc biệt ! @ # $
    - Tách log bằng dấu ;
    """
    remove_chars = "!@#$"
    table = str.maketrans("", "", remove_chars)

    cleaned_text = log_text.translate(table)

    logs = [log.strip() for log in cleaned_text.split(";") if log.strip()]

    return logs


def filter_alert_logs():
    """
    Lọc các log chứa ERROR hoặc CRITICAL bằng List Comprehension
    """
    global processed_logs

    processed_logs = [
        log for log in raw_logs
        if "ERROR" in log.upper() or "CRITICAL" in log.upper()
    ]

    return processed_logs


def mask_ip_logs():
    """
    Che giấu 2 octet cuối của địa chỉ IP
    Ví dụ:
    192.168.1.1 -> 192.168.*.*
    """
    masked_logs = []

    for log in processed_logs:
        words = log.split()

        for i in range(len(words)):
            if "." in words[i]:
                parts = words[i].split(".")

                if len(parts) == 4:
                    words[i] = ".".join(parts[:2] + ["*", "*"])

        masked_logs.append(" ".join(words))

    return masked_logs


while True:
    print("\n============= SECURITY LOG ANALYZER =============")
    print("1. Nhập và làm sạch dữ liệu Log thô")
    print("2. Lọc các Log cảnh báo mức độ cao")
    print("3. Mã hóa địa chỉ IP ")
    print("4. Đóng hệ thống")
    print("=================================================")

    choice = input("Chọn chức năng (1-4): ")

    if choice == "1":
        print("\n--- NẠP DỮ LIỆU LOG ---")

        log_input = input(
            "Nhập chuỗi log thô (cách nhau bởi dấu ;): "
        )

        raw_logs = clean_logs(log_input)

        print(
            f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống."
        )

    elif choice == "2":
        print("\n--- LỌC CẢNH BÁO ---")

        if not raw_logs:
            print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
            continue

        alerts = filter_alert_logs()

        if alerts:
            print(f"Tìm thấy {len(alerts)} cảnh báo nguy hiểm:")
            for log in alerts:
                print("-", log)
        else:
            print("Không tìm thấy cảnh báo nguy hiểm.")

    elif choice == "3":
        print("\n--- MÃ HÓA IP ---")

        if not raw_logs:
            print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
            continue

        safe_logs = mask_ip_logs()

        if safe_logs:
            print("Báo cáo log an toàn:")
            for index, log in enumerate(safe_logs, start=1):
                print(f"{index}. {log}")
        else:
            print("Chưa có log cảnh báo để mã hóa.")

    elif choice == "4":
        print("\nĐóng hệ thống...")
        print("Tạm biệt!")
        break

    else:
        print("Lựa chọn không hợp lệ. Vui lòng chọn từ 1 đến 4.")