//! 把六位数字渲染为灰度 PNG，响应中只返回图像。

use crate::ApiError;
use axum::http::StatusCode;
use data_encoding::BASE64;
use ring::rand::{SecureRandom, SystemRandom};

pub(super) const DIGIT_COUNT: usize = 6;
const WIDTH: usize = 188;
const HEIGHT: usize = 48;
const GLYPHS: [[u8; 7]; 10] = [
    [
        0b01110, 0b11011, 0b10001, 0b10001, 0b10001, 0b11011, 0b01110,
    ],
    [
        0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
    ],
    [
        0b01110, 0b11011, 0b00011, 0b00110, 0b01100, 0b11000, 0b11111,
    ],
    [
        0b11110, 0b00011, 0b00011, 0b01110, 0b00011, 0b11011, 0b01110,
    ],
    [
        0b00010, 0b00110, 0b01110, 0b11010, 0b11111, 0b00010, 0b00010,
    ],
    [
        0b11111, 0b11000, 0b11000, 0b11110, 0b00011, 0b11011, 0b01110,
    ],
    [
        0b00110, 0b01100, 0b11000, 0b11110, 0b11011, 0b11011, 0b01110,
    ],
    [
        0b11111, 0b00011, 0b00110, 0b00110, 0b01100, 0b01100, 0b01100,
    ],
    [
        0b01110, 0b11011, 0b11011, 0b01110, 0b11011, 0b11011, 0b01110,
    ],
    [
        0b01110, 0b11011, 0b11011, 0b01111, 0b00011, 0b00110, 0b01100,
    ],
];

fn random_bytes(buffer: &mut [u8]) -> Result<(), ApiError> {
    SystemRandom::new()
        .fill(buffer)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "验证码生成失败"))
}

pub(super) fn digits() -> Result<[u8; DIGIT_COUNT], ApiError> {
    let mut output = [0; DIGIT_COUNT];
    random_bytes(&mut output)?;
    for digit in &mut output {
        // 排除不能均分成十组的尾部取值，保持每个数字等概率。
        while *digit >= 250 {
            random_bytes(std::slice::from_mut(digit))?;
        }
        *digit = b'0' + *digit % 10;
    }
    Ok(output)
}

pub(super) fn data_url(digits: &[u8; DIGIT_COUNT]) -> Result<String, ApiError> {
    let mut pixels = [0; WIDTH * HEIGHT];
    random_bytes(&mut pixels)?;
    for pixel in &mut pixels {
        *pixel = 223 + *pixel % 32;
    }
    let mut shape = [0; DIGIT_COUNT * 4];
    random_bytes(&mut shape)?;
    for (index, digit) in digits.iter().enumerate() {
        let [left, top, tilt, shade] = shape[index * 4..][..4]
            .try_into()
            .expect("固定图形参数长度");
        let left = 9 + index * 29 + usize::from(left % 4);
        let top = 5 + usize::from(top % 10);
        let shade = 25 + shade % 49;
        let glyph = GLYPHS[usize::from(digit - b'0')];
        for (row, bits) in glyph.into_iter().enumerate() {
            let shear = if tilt % 2 == 0 { row } else { 6 - row };
            for column in 0..5 {
                if bits & (0b10000 >> column) == 0 {
                    continue;
                }
                for line in top + row * 4..top + (row + 1) * 4 {
                    let start = line * WIDTH + left + column * 4 + shear;
                    pixels[start..start + 4].fill(shade);
                }
            }
        }
    }
    // 用两条细曲线打散整齐的字符轮廓，同时保留主体笔画的反差。
    for column in 0..WIDTH {
        for (base, phase) in [(12, f32::from(shape[0])), (32, f32::from(shape[1]))] {
            let line = base + (8.0 * (column as f32 / 19.0 + phase).sin()).round() as i32;
            pixels[line as usize * WIDTH + column] = 145;
        }
    }
    let mut encoded = Vec::new();
    let mut encoder = png::Encoder::new(&mut encoded, WIDTH as u32, HEIGHT as u32);
    encoder.set_color(png::ColorType::Grayscale);
    let result = encoder
        .write_header()
        .and_then(|mut writer| writer.write_image_data(&pixels));
    result.map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "验证码生成失败"))?;
    Ok(format!("data:image/png;base64,{}", BASE64.encode(&encoded)))
}
