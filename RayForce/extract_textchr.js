#!/usr/bin/env node

import fs from 'fs/promises'
import { PNG } from 'pngjs'

const kInputRom = './rayforce_main_rom.bin'
const kOutputPng = './rayforce_textchr.png'
const kBaseAddress = 0x0D857C
const kChrWidth = 8
const kChrHeight = 8
const kTotalRows = 16
const kTotalCols = 16
const kBpp = 4
const kBytesPerDot = kBpp / 8
const kBytesPerRow = (kChrWidth * kBytesPerDot) | 0

const kOutputLargePng = './rayforce_textchr_large.png'
const kLargeTextTableBaseAddress = 0x0025C2

function extract_textchr(buffer) {
    const height = kTotalRows * kChrHeight
    const width = kTotalCols * kChrWidth

    const png = new PNG({ width, height })

    for (let t = 0; t < kTotalRows * kTotalCols; ++t) {
        const tileOffset = t * ((kChrWidth * kChrHeight * kBpp / 8) | 0) + kBaseAddress
        const tileX = (t % kTotalCols) * kChrWidth
        const tileY = Math.floor(t / kTotalCols) * kChrHeight

        const drawPixel = (px, py, val) => {
            const dx = py
            const dy = px
            const idx = (png.width * (dy + tileY) + (dx + tileX)) << 2
            const gray = val * 17
            png.data[idx] = gray     // R
            png.data[idx + 1] = gray // G
            png.data[idx + 2] = gray // B
            png.data[idx + 3] = val === 0 ? 0 : 255  // A
        }

        for (let y = 0; y < kChrHeight; ++y) {
            for (let x = 0; x < kChrWidth; x += 2) {
                const byte = buffer[tileOffset + (y * kBytesPerRow) + ((x * kBytesPerDot) | 0)]
                const p1 = (byte >> 4) & 0x0f
                const p2 = byte & 0x0f
                drawPixel(x, y, p1)
                drawPixel(x + 1, y, p2)
            }
        }
    }
    return png
}

function generateLargeText(srcpng, buffer) {
    const chrs = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ.?_'

    const width = kTotalCols * kChrWidth
    const height = Math.ceil(chrs.length / (kTotalCols * 0.5)) * (kChrHeight * 2)
    const png = new PNG({ width, height })

    for (let i = 0; i < chrs.length; ++i) {
        const c = chrs.charCodeAt(i)
        const dx = (i % (kTotalCols * 0.5)) * (kChrWidth * 2)
        const dy = ((i / (kTotalCols * 0.5)) | 0) * (kChrHeight * 2)
        for (let j = 0; j < 4; ++j) {
            const k = buffer[i * 4 + j + kLargeTextTableBaseAddress]
            const sx = (k % kTotalCols) * kChrWidth
            const sy = ((k / kTotalCols) | 0) * kChrHeight
            const ddx = (j >> 1) * kChrWidth
            const ddy = (1 - (j & 1)) * kChrHeight
            PNG.bitblt(srcpng, png, sx, sy, kChrWidth, kChrHeight, dx + ddx, dy + ddy)
        }
    }
    return png
}

async function main() {
    const buffer = await fs.readFile(kInputRom)

    const png = extract_textchr(buffer)
    const pngBuffer = PNG.sync.write(png)
    await fs.writeFile(kOutputPng, pngBuffer)
    console.log(`Successfully created ${kOutputPng} (${png.width}x${png.height})`)

    const png2 = generateLargeText(png, buffer)
    const png2Buffer = PNG.sync.write(png2)
    await fs.writeFile(kOutputLargePng, png2Buffer)
    console.log(`Successfully created ${kOutputLargePng} (${png2.width}x${png2.height})`)
}

main()
