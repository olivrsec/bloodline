#!/bin/sh
# Prints viewer/index.html with its stylesheet and scripts inlined.
cd "$(dirname "$0")" || exit 1
while IFS= read -r line; do
    case $line in
    *'<link rel="stylesheet"'*) echo '<style>'; cat style.css; echo '</style>' ;;
    *'<script src='*) f=${line#*src=\"}; echo '<script>'; cat "${f%%\"*}"; echo '</script>' ;;
    *) printf '%s\n' "$line" ;;
    esac
done < index.html
