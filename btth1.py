raw_logs = []
processed_logs = []

while True:
    choice = input("""
============= SECURITY LOG ANALYZER =============
1. Nhập và làm sạch dữ liệu Log thô
2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)
3. Mã hóa địa chỉ IP (Masking)
4. Đóng hệ thống
=================================================
Chọn chức năng (1-4): """)
    match choice:
        case "1":
            # - Sử dụng str.maketrans() và str.translate() để loại bỏ toàn bộ các ký tự đặc biệt (!@#$).
            # - Sử dụng split(';') (giả sử người dùng nhập nhiều log cách nhau dấu chấm phẩy) để tách chuỗi thành một danh sách (List).
            # - Lưu danh sách đã làm sạch vào biến toàn cục raw_logs.
            raw_log = input("Nhập log thô: ")
            # Làm sạch log
            translator = str.maketrans("", "", "!@#$")
            cleaned_log = raw_log.translate(translator)
            # Tách các log riêng biệt
            logs = cleaned_log.split(";")
            # Lưu vào danh sách đã làm sạch
            raw_logs.extend([log.strip() for log in logs if log.strip()])
        case "2":
            # Yêu cầu bắt buộc: Dùng List Comprehension để tạo ra một danh sách mới chỉ chứa những dòng log có chứa từ khóa "ERROR" hoặc "CRITICAL" (không phân biệt hoa thường).
            # Lưu kết quả vào biến processed_logs và in ra màn hình.
            processed_logs = [
                log
                for log in raw_logs
                if "ERROR" in log.upper() or "CRITICAL" in log.upper()
            ]
            for log in processed_logs:
                print(log)
        case "3":
            # - Duyệt qua từng chuỗi log. Sử dụng split() để tách các từ, tìm chuỗi có định dạng IP (chứa dấu chấm).
            # - Sử dụng replace() hoặc cắt chuỗi kết hợp join() để biến 192.168.1.1 thành 192.168.*.*.
            # - Bắt buộc Return danh sách log đã mã hóa và in ra.

            masked_logs = []
            for log in processed_logs:
                words = log.split()
                masked_words = [
                    (
                        word
                        if "." not in word
                        else ".".join(word.split(".")[:2] + ["*", "*"])
                    )
                    for word in words
                ]
                masked_logs.append(" ".join(masked_words))
            for log in masked_logs:
                print(log)
        case "4":
            print("Kết thúc!")
            break
        case _:
            print("Dữ liệu không hợp lệ")
