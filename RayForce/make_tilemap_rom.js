#!/usr/bin/env node

import fs from 'fs/promises'
import util from 'util'
import {unzip} from 'fflate'

const kRomFilePath = '../roms/rayforcej.zip'

const kRomFiles = [
    'd66-06.ic48',
    'd66-07.ic49',
]

async function main() {
    try {
        const buffer = await fs.readFile(kRomFilePath)
        const options = {
            filter: (file) => kRomFiles.includes(file.name),
        }
        const loadedZip = await util.promisify(unzip)(buffer, options)

        const n = kRomFiles.length
        const romData0 = loadedZip[kRomFiles[0]]
        const romData1 = loadedZip[kRomFiles[1]]

        if (!romData0 || !romData1) {
            console.error('Error: ROM files not found in zip.')
            return
        }

        const totalSize = romData0.length + romData1.length
        const interleaved = new Uint8Array(totalSize)
        
        // ROM_LOAD32_WORD interleaves 2 bytes from each ROM
        for (let i = 0; i < romData0.length; i += 2) {
            const destOffset = i * 2
            // Word from first ROM
            interleaved[destOffset + 0] = romData0[i + 0]
            interleaved[destOffset + 1] = romData0[i + 1]
            // Word from second ROM
            interleaved[destOffset + 2] = romData1[i + 0]
            interleaved[destOffset + 3] = romData1[i + 1]
        }

        await fs.writeFile('./rayforce_tilemap_rom.bin', interleaved)
        console.log('Successfully created rayforce_tilemap_rom.bin')
    } catch (err) {
        console.error('Error:', err.message)
    }
}

main()
