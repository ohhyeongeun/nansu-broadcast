"""nansu: 난수방송 스타일 암호 놀이 도구 (교육·취미용).

층(layer)별로 따로 쓰거나 이어 붙여 쓸 수 있습니다.

- encoding:   자모 부호표, 스트래들링 체커보드, 암호책
- handcipher: 사슬덧셈 또는 일회용 난수표를 mod 10으로 더하기
- broadcast:  5자리 묶음, 호출부호·묶음 수·검사숫자, "NNN페지 NN번" 방송문, 가짜 방송
- modern:     Argon2id + AES-256-GCM / ChaCha20-Poly1305, X25519 + ML-KEM-768 혼합 공개키
- stego:      무손실 PNG 최하위 비트(LSB)에 숨기기
- audio:      16톤 MFSK WAV + 리드-솔로몬 오류 정정
- pipeline:   위 층들을 잇는 보내기·받기
"""

__version__ = "0.1.0"
