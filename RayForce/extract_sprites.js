#!/usr/bin/env node

import fs from 'fs/promises'
import { PNG } from 'pngjs'

const kInputRom = './rayforce_sprite_rom.bin'
const kOutputPng = './rayforce_sprites.png'
const kSpriteWidth = 16
const kSpriteHeight = 16
const kSpritesPerRow = 128
const kPixelsPerRow = kSpriteWidth * kSpritesPerRow // 512

async function main() {
    try {
        const buffer = await fs.readFile(kInputRom)
        const totalSprites = buffer.length / 128 // 128 bytes per sprite (16x16 at 4bpp)
        const totalRows = Math.ceil(totalSprites / kSpritesPerRow)
        const height = totalRows * kSpriteHeight
        const width = kPixelsPerRow

        const png = new PNG({ width, height })

        for (let s = 0; s < totalSprites; s++) {
            const spriteOffset = s * 128
            const spriteX = (s % kSpritesPerRow) * kSpriteWidth
            const spriteY = Math.floor(s / kSpritesPerRow) * kSpriteHeight

            for (let y = 0; y < kSpriteHeight; y++) {
                for (let x = 0; x < kSpriteWidth; x += 2) {
                    const byte = buffer[spriteOffset + (y * 8) + (x / 2)]
                    // packed_lsb: Low nibble first pixel, high nibble second pixel
                    const p1 = byte & 0x0f
                    const p2 = (byte >> 4) & 0x0f

                    const drawPixel = (px, py, val) => {
                        const dx = py
                        const dy = kSpriteHeight - px - 1
                        const idx = (png.width * (dy + spriteY) + (dx + spriteX)) << 2
                        const gray = val * 17
                        png.data[idx] = gray     // R
                        png.data[idx + 1] = gray // G
                        png.data[idx + 2] = gray // B
                        png.data[idx + 3] = val === 0 ? 0 : 255  // A
                    }

                    drawPixel(x, y, p1)
                    drawPixel(x + 1, y, p2)
                }
            }
        }

        const pngBuffer = PNG.sync.write(png)
        await fs.writeFile(kOutputPng, pngBuffer)
        console.log(`Successfully created ${kOutputPng} (${width}x${height})`)
    } catch (err) {
        console.error('Error:', err.message)
    }
}

main()
