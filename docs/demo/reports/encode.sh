#!/bin/sh
# encode.sh framesdir out-basename
ffmpeg -loglevel error -y -f concat -i "$1/concat.txt" -vf "fps=10,split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" "$2.gif"
ffmpeg -loglevel error -y -f concat -i "$1/concat.txt" -vf "fps=30,format=yuv420p,pad=ceil(iw/2)*2:ceil(ih/2)*2" -c:v libx264 -crf 20 -movflags +faststart "$2.mp4"
ls -la "$2.gif" "$2.mp4"
