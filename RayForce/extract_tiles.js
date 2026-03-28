#!/usr/bin/env node

import fs from 'fs/promises'
import { PNG } from 'pngjs'

const kInputRom = './rayforce_tilemap_rom.bin'
const kOutputPng = './rayforce_tiles.png'
const kTileWidth = 16
const kTileHeight = 16
const kTilesPerRow = 128
const kPixelsPerRow = kTileWidth * kTilesPerRow // 512

async function main() {
    try {
        const buffer = await fs.readFile(kInputRom)
        const totalTiles = buffer.length / 128 // 128 bytes per tile (16x16 at 4bpp)
        const totalRows = Math.ceil(totalTiles / kTilesPerRow)
        const height = totalRows * kTileHeight
        const width = kPixelsPerRow

        const png = new PNG({ width, height })

        for (let t = 0; t < totalTiles; t++) {
            const tileOffset = t * 128
            const tileX = (t % kTilesPerRow) * kTileWidth
            const tileY = Math.floor(t / kTilesPerRow) * kTileHeight

            for (let y = 0; y < kTileHeight; y++) {
                for (let x = 0; x < kTileWidth; x += 2) {
                    const byte = buffer[tileOffset + (y * 8) + (x / 2)]
                    // packed_lsb: Low nibble first, high nibble second
                    const p1 = byte & 0x0f
                    const p2 = (byte >> 4) & 0x0f

                    const drawPixel = (px, py, val) => {
                        const dx = py
                        const dy = kTileHeight - px - 1
                        const idx = (png.width * (dy + tileY) + (dx + tileX)) << 2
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
