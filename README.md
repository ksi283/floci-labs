# floci-labs

Môi trường AWS giả lập bằng [Floci](https://floci.io) cho đội phát triển, dùng để làm việc với IAM, throttling và eventual consistency. Toàn bộ chạy bằng Docker.

Lab không kết nối AWS thật. Kết quả chỉ đối chiếu với kỳ vọng của bộ test.

## Yêu cầu

- Docker Engine và Docker Compose v2. Đã kiểm thử trên Ubuntu 22.04 với Docker Engine 29.3.0 và Compose 2.40.
- Không cần cài Python trên host. Các script chạy trong container `tools`.

## Bắt đầu nhanh

```bash
chmod +x lab.sh      # chỉ cần khi file mất quyền thực thi
./lab.sh up          # khởi động Floci, iamlag, bootstrap IAM, autoheal và dockerwatch
./lab.sh test        # bộ test allow/deny của IAM (13 trường hợp), đi qua iamlag
```

Luôn dùng `./lab.sh up`, không dùng `docker compose up -d` một mình. Bước bootstrap tạo identity IAM và secret. Nếu bỏ qua bước này, các lệnh sau sẽ không có credential hợp lệ.

## Lệnh

| Lệnh | Mô tả |
|---|---|
| `up` | Khởi động floci và iamlag, chạy bootstrap IAM, sau đó khởi động autoheal và dockerwatch |
| `bootstrap` | Tạo hoặc kiểm tra các identity IAM (có thể chạy lại) |
| `rotate` | Cấp key mới cho các user bootstrap |
| `test` | Bộ test allow/deny của IAM (13 trường hợp) |
| `throttle` | Kiểm thử throttling bằng FIS và hành vi retry của SDK |
| `eventual` | Kiểm thử độ trễ lan truyền IAM và mẫu retry của ứng dụng |
| `containers` | Kiểm thử container thật: Lambda, RDS, ECS, EC2 và ECR round trip |
| `logs` | Theo dõi log của floci và iamlag |
| `down` | Dừng container, giữ lại volume và secret |
| `reset` | Xóa container, volume dữ liệu Floci và secret đã sinh (có xác nhận) |

`source ./env.sh` nạp profile `floci-admin` cho AWS CLI hoặc SDK trên host.

## Cổng và endpoint

| Địa chỉ | Vai trò |
|---|---|
| `127.0.0.1:4566` | iamlag. Dev và ứng dụng dùng cổng này. Mutation IAM có độ trễ giả định 1 đến 4 giây |
| `127.0.0.1:4567` | Floci trực tiếp, không có độ trễ. Dùng để gỡ lỗi và đối chiếu |

Cả hai cổng chỉ bind loopback. Floci không có xác thực ở tầng mạng và không được mở ra mạng ngoài.

## Thành phần

| Service | Vai trò | Mã nguồn |
|---|---|---|
| `floci` | Floci 2.6.0 với enforcement IAM, S3 auth và SCP bật. Mount docker.sock để chạy container cho Lambda, ECS, ECR, RDS và EC2 | [compose.yml](compose.yml) |
| `iamlag` | Proxy trì hoãn 15 mutation IAM, độ trễ ngẫu nhiên đều trong [1, 4] giây | [tools/iamlag_proxy.py](tools/iamlag_proxy.py) |
| `autoheal` | Khởi động lại container có label `autoheal=true` khi healthcheck báo unhealthy. Thay thế image bên thứ ba | [tools/autoheal.py](tools/autoheal.py) |
| `dockerwatch` | Giám sát phát hiện trên quyền Docker (R1 đến R5). Chỉ cảnh báo, không chặn | [tools/docker_watch.py](tools/docker_watch.py) |
| `tools` | Image Python 3.12 với boto3, dùng cho bootstrap và test. Chạy theo profile `tools` | [tools/Dockerfile](tools/Dockerfile) |

Enforcement IAM của Floci tắt theo mặc định, khi đó mọi request bị từ chối đều được cho phép. Lab bật ba cờ: `FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED`, `FLOCI_SERVICES_S3_ENFORCE_AUTH` và `FLOCI_SERVICES_ORGANIZATIONS_SCP_ENFORCEMENT_ENABLED`.

## Quy tắc vận hành

- Key `test`/`test` là root stand-in và bỏ qua mọi policy. Chỉ bootstrap được dùng. Không cấp cho dev hoặc ứng dụng.
- Key cũ trong `aws/credentials` bị từ chối khi bật enforcement. Xóa file này.
- Template của app-role nằm ở [policies/app-role-policy.json](policies/app-role-policy.json): S3, SQS, DynamoDB (GetItem, PutItem, UpdateItem trên bảng `app-*`) và Secrets Manager (GetSecretValue trên `app/*`). Sửa template rồi chạy `./lab.sh bootstrap` để áp dụng.
- **Trễ IAM:** quyền vừa cấp hoặc vừa thu hồi có thể chưa có hiệu lực trong vài giây. Ứng dụng phải retry có giới hạn khi gặp `AccessDenied` ngay sau khi cấp quyền. Mẫu nằm trong [tests/eventual_check.py](tests/eventual_check.py) (`call_with_retry`) và [scripts/bootstrap_iam.py](scripts/bootstrap_iam.py).
- **Retry của botocore:** `max_attempts` là số lần retry sau lần gửi đầu, nên tổng số request tối đa là 1 + `max_attempts`. Không dùng `max_attempts=1` để mô tả là "không retry".
- **Giám sát phát hiện (dockerwatch):** cảnh báo được ghi vào `reports/audit/alerts.jsonl`, không chặn thao tác và không ghi nội dung lệnh exec.
  - R1: container mount docker.sock
  - R2: container chạy privileged
  - R3: exec vào container không do Floci tạo
  - R4: container được tạo từ image ngoài danh sách cho phép
  - R5: lệnh exec chứa từ khóa dạng mật khẩu

  Hạn chế: chỉ thấy hoạt động qua API, tên `floci-aws-*` có thể bị giả mạo, và healthcheck được bỏ qua khi khớp đúng lệnh cấu hình của container.
- Sửa `tools/Dockerfile` thì chạy `docker compose build tools`. Lab không tự build lại. `tools/iamlag_proxy.py` được mount trực tiếp: sau khi sửa, chạy `docker compose restart iamlag`.
- `FLOCI_HOSTNAME=floci` khiến URL trả về (ví dụ QueueUrl) có host `floci`. Trong Docker network thì hoạt động. Từ host cần thêm `127.0.0.1 floci` vào `/etc/hosts`. Vì vậy bộ test chạy trong container.
- Dữ liệu Floci, gồm secret IAM và session ở dạng plaintext, nằm trong volume Docker, không nằm trong repository. Ai có quyền Docker vẫn đọc được qua container.

## Ứng dụng tạm bỏ

Service `app` chưa được định nghĩa trong compose. Image `floci/app:latest` không pull được: không có trên Docker Hub và repository không có Dockerfile.

Khi có image thật:

1. Thêm service `app` vào [compose.yml](compose.yml) với `AWS_ENDPOINT_URL=http://iamlag:4566`, `AWS_DEFAULT_REGION=us-east-1`, `AWS_PROFILE=app`, và `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE` trỏ tới các file trong `/run/secrets`. Không đặt `AWS_ACCESS_KEY_ID` hoặc `AWS_SECRET_ACCESS_KEY`, và không dùng `test`.
2. Khai báo secret `aws_credentials` và `aws_config` từ `secrets/app/credentials` và `secrets/app/config`. Bootstrap đã sinh sẵn hai file này.
3. Thêm `app` vào lệnh `up` và `rotate` trong [lab.sh](lab.sh).
4. Ghim image theo digest, không dùng `latest`:

   ```bash
   docker image inspect <image> --format '{{index .RepoDigests 0}}'
   ```

## Đối chiếu với AWS thật

Hiện chưa có AWS sandbox, nên phần này chưa chạy được. Lệnh dự kiến khi có sandbox:

```bash
docker compose run --rm -e AWS_ENDPOINT_URL= -e AWS_ACCESS_KEY_ID=... -e AWS_SECRET_ACCESS_KEY=... tools \
  python tests/iam_conformance.py --target aws --expect-account <12 số>
```

Các khác biệt cần được ghi lại và phân tích trước khi kết luận. Giá trị `propagation_s` đo qua iamlag là dữ liệu của mô hình giả định, không phải dữ liệu AWS. Cần hiệu chỉnh bằng sandbox trước khi tin vào con số này.

## Kết quả kiểm chứng gần nhất (2026-12-03)

| Kiểm thử | Lệnh | Kết quả | Báo cáo |
|---|---|---|---|
| IAM allow/deny (qua iamlag) | `./lab.sh test` | 13/13 PASS | `reports/iam-conformance-floci-20261203-022823.json` |
| Throttling (FIS, SDK retry) | `./lab.sh throttle` | 6/6 PASS | `reports/throttle-floci-20261203-022314.json` |
| Eventual consistency (iamlag) | `./lab.sh eventual` | 6/6 PASS | `reports/eventual-floci-20261203-022525.json` |
| Container thật: Lambda, RDS, ECS, EC2 | `./lab.sh containers` | 13/13 PASS | `reports/docker-services-floci-20261203-102127.json` |
| ECR round trip | `./lab.sh containers` | 6/6 PASS | `reports/ecr-roundtrip-20261203-172127.json` |

Thư mục `reports/` không nằm trong repository (xem `.gitignore`). Các báo cáo trên nằm trên máy chạy lab.

Chưa kiểm chứng: service `app` (chưa có image), đối chiếu với AWS thật (chưa có sandbox), R2 của dockerwatch, `dynamodb:LeadingKeys` và `ConsistentRead`.

## Dọn thư mục `./data` từ phiên bản trước

File trong `./data` do bản trước tạo ra thuộc root, nên user thường không xóa được. Xóa bằng container, chỉ mount đúng thư mục đó:

```bash
docker compose down
docker run --rm --pull never --network none --entrypoint sh -v "$PWD/data:/legacy" floci/floci:2.6.0 \
  -c 'cd /legacy && rm -rf -- ./* ./.[!.]* ./..?*'
rmdir data
```

Lệnh này xóa toàn bộ state Floci cũ. Sau đó chạy lại `./lab.sh up` để tạo lại identity và secret.
