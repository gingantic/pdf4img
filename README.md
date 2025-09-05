# Telegram Converter Bot

A powerful Telegram bot that converts between images and PDFs with advanced security features and batch processing capabilities.

## 🚀 Features

### Image to PDF Conversion
- **Multiple Image Support**: Send multiple images and combine them into a single PDF
- **No Margins**: Images are converted with no margins for maximum space usage
- **Batch Processing**: Upload images via ZIP files for efficient batch processing
- **Supported Formats**: JPG, JPEG, PNG, BMP, GIF, TIFF, WebP, AVIF

### PDF to Image Conversion
- **Page Extraction**: Convert PDF pages to individual images
- **High Quality**: Maintains original image quality during conversion
- **Multiple Pages**: Handles PDFs with multiple pages

### Security Features
- **Zip Bomb Protection**: Advanced security against malicious ZIP files
- **File Size Limits**: Configurable file size restrictions
- **Path Traversal Protection**: Prevents directory traversal attacks
- **Compression Ratio Analysis**: Detects suspicious compression patterns
- **Extraction Timeout**: Prevents resource exhaustion attacks

## 📋 Commands

| Command | Description |
|---------|-------------|
| `/start` | Start the bot and get welcome message |
| `/help` | Show detailed usage instructions |
| `/topdf` | Convert uploaded images to PDF |
| `/toimages` | Convert uploaded PDF to images |
| `/clear` | Clear all uploaded files and start over |

## 🛠️ Installation

### Prerequisites
- Python 3.7+
- Telegram Bot Token
- Telegram API credentials

### Setup

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd telegram-converter-bot
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure environment variables**
   ```bash
   cp env_example.txt .env
   ```
   
   Edit `.env` file with your credentials:
   ```
   API_ID=your_api_id_here
   API_HASH=your_api_hash_here
   BOT_TOKEN=your_bot_token_here
   ```

4. **Get Telegram API credentials**
   - Visit [https://my.telegram.org/apps](https://my.telegram.org/apps)
   - Create a new application
   - Copy API ID and API Hash to your `.env` file

5. **Run the bot**
   ```bash
   python main.py
   ```

## 📁 File Structure

```
telegram-converter-bot/
├── main.py                 # Main bot application
├── requirements.txt        # Python dependencies
├── env_example.txt        # Environment variables template
├── .env                   # Your environment variables (not in git)
├── .gitignore            # Git ignore rules
└── README.md             # This file
```

## 🔧 Configuration

### File Size Limits
- **Maximum file size**: 50MB per file
- **Maximum ZIP size**: 50MB
- **Maximum extracted size**: 50MB total

### Security Limits
- **Maximum ZIP entries**: 200 files
- **Maximum compression ratio**: 1:100
- **Maximum recursion depth**: 1 (no nested zips)
- **Extraction timeout**: 30 seconds

## 📖 Usage Examples

### Converting Images to PDF
1. Send one or more image files to the bot
2. Type `/topdf` to convert them to a single PDF
3. Download the generated PDF

### Converting PDF to Images
1. Send a PDF file to the bot
2. Type `/toimages` to convert all pages to images
3. Download the individual image files

### Batch Processing with ZIP
1. Create a ZIP file containing multiple images
2. Send the ZIP file to the bot
3. Use `/topdf` to convert all images in the ZIP to a single PDF

## 🔒 Security Features

The bot includes comprehensive security measures:

- **Zip Bomb Protection**: Detects and prevents zip bomb attacks
- **File Validation**: Validates file types and sizes before processing
- **Path Traversal Protection**: Prevents malicious file path attacks
- **Resource Limits**: Configurable limits to prevent resource exhaustion
- **Timeout Protection**: Prevents long-running operations from hanging

## 📝 Logging

The bot maintains detailed logs:
- **Bot Interactions**: General bot activity and errors
- **User Interactions**: User commands and file processing activities

Log files:
- `bot_interactions.log` - General bot logs
- `user_interactions.log` - User-specific activity logs

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## ⚠️ Disclaimer

This bot is designed for legitimate file conversion purposes. Users are responsible for ensuring they have the right to convert and process the files they upload. The bot includes security measures, but users should always be cautious when processing files from unknown sources.

## 🆘 Support

If you encounter any issues or have questions:
1. Check the logs for error messages
2. Ensure your environment variables are correctly set
3. Verify your Telegram API credentials
4. Check that all dependencies are properly installed

## 🔄 Updates

The bot automatically handles:
- File format validation
- Error recovery
- Memory management
- Cleanup of temporary files

---

**Note**: Make sure to keep your `.env` file secure and never commit it to version control. The bot requires valid Telegram API credentials to function properly.
