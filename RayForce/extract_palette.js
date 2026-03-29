import fs from 'fs/promises';
import { PNG } from 'pngjs';

const kInputRom = './rayforce_main_rom.bin';
const kOutputPng = './rayforce_palette.png';
const kPaletteStart = 0xB2192;
const kPaletteEnd = 0xB4812;
const kRedTableOffset = 0x0006A0;
const kGreenTableOffset = 0x000720;
const kBlueTableOffset = 0x0007A0;
const kColorsPerPalette = 16;
const kSquareSize = 7;
const kPadding = 1;
const kCellSize = kSquareSize + kPadding; // 8x8

async function main() {
    try {
        const buffer = await fs.readFile(kInputRom);

        // Extract conversion tables from ROM (68000 is BE)
        // Each table entry is accessed as a long (4 bytes) in the original code:
        // move.l (paletRedTable,PC,D0.w), D0
        const paletRedTable = [];
        for (let i = 0; i < 32; i++) {
            paletRedTable.push(buffer.readUInt32BE(kRedTableOffset + i * 4));
        }

        const paletGreenTable = [];
        for (let i = 0; i < 32; i++) {
            paletGreenTable.push(buffer.readUInt32BE(kGreenTableOffset + i * 4));
        }

        const paletBlueTable = [];
        for (let i = 0; i < 32; i++) {
            paletBlueTable.push(buffer.readUInt32BE(kBlueTableOffset + i * 4));
        }

        const paletteData = buffer.slice(kPaletteStart, kPaletteEnd);
        const totalColors = Math.floor(paletteData.length / 2);
        const totalPalettes = Math.ceil(totalColors / kColorsPerPalette);

        const width = kColorsPerPalette * kCellSize;
        const height = totalPalettes * kCellSize;

        const png = new PNG({ width, height });

        for (let i = 0; i < totalColors; i++) {
            // Read as Big Endian 16-bit word
            const colorWord = paletteData.readUInt16BE(i * 2);
            
            // RGB555: xRRRRRGGGGGBBBBB
            const r5 = (colorWord >> 10) & 0x1F;
            const g5 = (colorWord >> 5) & 0x1F;
            const b5 = colorWord & 0x1F;

            // Combine components using the tables as the original 68020 code does:
            // D0 = RedTable[r5] + GreenTable[g5] + BlueTable[b5]
            const color32 = paletRedTable[r5] + paletGreenTable[g5] + paletBlueTable[b5];
            
            // The F3 palette format after conversion is xRGB or similar.
            // Based on the tables:
            // Red values are like 0x00RR0000
            // Green values are like 0x0000GG00
            // Blue values are like 0x000000BB
            const r8 = (color32 >> 16) & 0xFF;
            const g8 = (color32 >> 8) & 0xFF;
            const b8 = color32 & 0xFF;

            const palIdx = Math.floor(i / kColorsPerPalette);
            const colIdx = i % kColorsPerPalette;

            const startX = colIdx * kCellSize;
            const startY = palIdx * kCellSize;

            for (let y = 0; y < kSquareSize; y++) {
                for (let x = 0; x < kSquareSize; x++) {
                    const idx = ((startY + y) * width + (startX + x)) << 2;
                    png.data[idx] = r8;
                    png.data[idx + 1] = g8;
                    png.data[idx + 2] = b8;
                    png.data[idx + 3] = 255;
                }
            }
        }

        const pngBuffer = PNG.sync.write(png);
        await fs.writeFile(kOutputPng, pngBuffer);
        console.log(`Successfully extracted palette to ${kOutputPng} (${width}x${height})`);
        console.log(`Total colors: ${totalColors}, Total palettes: ${totalPalettes}`);

    } catch (err) {
        console.error('Error:', err);
    }
}

main();
