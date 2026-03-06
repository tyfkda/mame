#!/usr/bin/env node

import fs from 'fs/promises'
import util from 'util'
import {unzip} from 'fflate'

const kRomFilePath = '../roms/rayforcej.zip'

const kRomFiles = [
    'd66-03.ic45',
    'd66-04.ic46',
]

async function main() {
    try {
        const buffer = await fs.readFile(kRomFilePath)
        const options = {
            filter: (file) => kRomFiles.includes(file.name),
        }
        const loadedZip = await util.promisify(unzip)(buffer, options)

        const n = kRomFiles.length
        const totalSize = 0x100000 * n
        const interleaved = new Uint8Array(totalSize)
        
        for (let i = 0; i < n; ++i) {
            const romFile = kRomFiles[i]
            const romData = loadedZip[romFile]
            if (!romData) {
                console.error(`Error: ${romFile} not found in zip.`)
                return
            }
            for (let j = 0; j < romData.length; ++j) {
                interleaved[j * n + i] = romData[j]
            }
        }
        await fs.writeFile('./rayforce_sprite_rom.bin', interleaved)
        console.log('Successfully created rayforce_sprite_rom.bin')
    } catch (err) {
        console.error('Error:', err.message)
    }
}

main()
