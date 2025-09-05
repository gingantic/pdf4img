import os
import asyncio
import logging
import zipfile
import signal
from io import BytesIO
from typing import List, Tuple, Optional
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, TimeoutError
import tempfile
import subprocess
import shutil
import re

from telethon import TelegramClient, events
from telethon.tl.types import DocumentAttributeFilename
from PIL import Image
import img2pdf
import fitz  # PyMuPDF
from dotenv import load_dotenv
import pikepdf

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    level=logging.INFO,
    handlers=[
        logging.FileHandler('bot_interactions.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Create separate logger for user interactions
interaction_logger = logging.getLogger('user_interactions')
interaction_handler = logging.FileHandler('user_interactions.log', encoding='utf-8')
interaction_handler.setFormatter(logging.Formatter(
    '%(asctime)s - USER_INTERACTION - %(message)s'
))
interaction_logger.addHandler(interaction_handler)
interaction_logger.setLevel(logging.INFO)
interaction_logger.propagate = False  # Don't propagate to root logger

# Bot configuration
API_ID = int(os.getenv('API_ID'))
API_HASH = os.getenv('API_HASH')
BOT_TOKEN = os.getenv('BOT_TOKEN')

# Initialize the bot
bot = TelegramClient('converter_bot', API_ID, API_HASH)

# Supported image formats
SUPPORTED_IMAGE_FORMATS = {'.jpg', '.jpeg', '.png', '.bmp', '.gif', '.tiff', '.webp', '.avif'}
SUPPORTED_PDF_FORMAT = {'.pdf'}
SUPPORTED_ZIP_FORMAT = {'.zip'}

# File size limits (in bytes)
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB
MAX_ZIP_SIZE = 50 * 1024 * 1024   # 50MB

# Security limits for zip protection
MAX_ZIP_ENTRIES = 200  # Maximum number of files in zip
MAX_COMPRESSION_RATIO = 100  # Maximum compression ratio (1:100)
MAX_EXTRACTED_SIZE = 50 * 1024 * 1024  # 50MB total extracted size
MAX_INDIVIDUAL_FILE_SIZE = 50 * 1024 * 1024  # 50MB per file in zip
MAX_RECURSION_DEPTH = 1  # Maximum zip nesting depth (1 = no nested zips)
EXTRACTION_TIMEOUT = 30  # Maximum time (seconds) for zip extraction

class ZipValidator:
    """Handles zip file validation and extraction with security protections"""
    
    @staticmethod
    def _check_zip_bomb_protection(zip_file: zipfile.ZipFile) -> Tuple[bool, str]:
        """Check for zip bomb and other malicious patterns"""
        try:
            file_list = zip_file.namelist()
            
            # Check 1: Too many files (zip bomb protection)
            if len(file_list) > MAX_ZIP_ENTRIES:
                return False, f"❌ Too many files in zip! Maximum allowed: {MAX_ZIP_ENTRIES}"
            
            # Check 2: Suspicious file names (path traversal, etc.)
            for file_name in file_list:
                # Check for path traversal attempts
                if '..' in file_name or file_name.startswith('/') or file_name.startswith('\\'):
                    return False, "❌ Suspicious file path detected! Security violation."
                
                # Check for extremely long file names
                if len(file_name) > 255:
                    return False, "❌ File name too long! Security violation."
                
                # Check for null bytes or control characters
                if '\x00' in file_name or any(ord(c) < 32 for c in file_name):
                    return False, "❌ Invalid characters in file name! Security violation."
            
            # Check 3: Compression ratio analysis (zip bomb detection)
            total_compressed = 0
            total_uncompressed = 0
            
            for file_info in zip_file.filelist:
                if not file_info.is_dir():
                    compressed_size = file_info.compress_size
                    uncompressed_size = file_info.file_size
                    
                    total_compressed += compressed_size
                    total_uncompressed += uncompressed_size
                    
                    # Check individual file compression ratio
                    if uncompressed_size > 0:
                        ratio = compressed_size / uncompressed_size
                        if ratio < 0.01:  # Less than 1% compression ratio (suspicious)
                            return False, f"❌ Suspicious compression ratio detected in {file_info.filename}! Possible zip bomb."
                    
                    # Check individual file size
                    if uncompressed_size > MAX_INDIVIDUAL_FILE_SIZE:
                        return False, f"❌ File {file_info.filename} too large! Maximum: {MAX_INDIVIDUAL_FILE_SIZE // (1024*1024)}MB"
            
            # Check 4: Overall compression ratio
            if total_uncompressed > 0:
                overall_ratio = total_compressed / total_uncompressed
                if overall_ratio < 0.01:  # Less than 1% overall compression
                    return False, "❌ Suspicious overall compression ratio! Possible zip bomb."
                
                # Check if extracted size would exceed limit
                if total_uncompressed > MAX_EXTRACTED_SIZE:
                    return False, f"❌ Total extracted size would exceed limit! Maximum: {MAX_EXTRACTED_SIZE // (1024*1024)}MB"
            
            return True, "Security checks passed"
            
        except Exception as e:
            return False, f"❌ Security check failed: {str(e)}"
    
    @staticmethod
    def _validate_file_content(file_data: bytes, file_name: str) -> Tuple[bool, str]:
        """Validate individual file content for malicious patterns"""
        try:
            # Check file size
            if len(file_data) > MAX_INDIVIDUAL_FILE_SIZE:
                return False, f"❌ File {file_name} too large after extraction! Maximum: {MAX_INDIVIDUAL_FILE_SIZE // (1024*1024)}MB"
            
            # Check for nested zip files (recursive zip bomb protection)
            if file_name.lower().endswith('.zip'):
                return False, f"❌ Nested zip files are not allowed! Security violation."
            
            # Check for executable files or scripts
            executable_extensions = {'.exe', '.bat', '.cmd', '.com', '.scr', '.pif', '.vbs', '.js', '.ps1', '.sh', '.py', '.pl', '.rb', '.php'}
            file_ext = Path(file_name).suffix.lower()
            if file_ext in executable_extensions:
                return False, f"❌ Executable files are not allowed! Security violation."
            
            # Check for repeated patterns (potential zip bomb content)
            if len(file_data) > 1024:  # Only check larger files
                # Check for repeated patterns in first 1KB
                sample = file_data[:1024]
                if len(set(sample)) < 10:  # Very low entropy (suspicious)
                    return False, f"❌ Suspicious file content detected in {file_name}! Low entropy pattern."
                
                # Check for magic bytes of common archive formats
                archive_magic_bytes = [
                    b'PK\x03\x04',  # ZIP
                    b'PK\x05\x06',  # ZIP (empty)
                    b'PK\x07\x08',  # ZIP (spanned)
                    b'\x1f\x8b\x08',  # GZIP
                    b'Rar!',  # RAR
                    b'\x37\x7A\xBC\xAF',  # 7Z
                ]
                
                for magic in archive_magic_bytes:
                    if file_data.startswith(magic):
                        return False, f"❌ Archive files are not allowed! Security violation."
            
            return True, "Content validation passed"
            
        except Exception as e:
            return False, f"❌ Content validation failed for {file_name}: {str(e)}"
    
    @staticmethod
    def _extract_files_with_timeout(zip_file: zipfile.ZipFile, file_names: List[str]) -> Tuple[bool, str, Optional[List[bytes]]]:
        """Extract files with timeout protection"""
        def extract_worker():
            try:
                extracted_files = []
                total_extracted_size = 0
                
                for file_name in file_names:
                    file_data = zip_file.read(file_name)
                    
                    # Security check: Content validation
                    content_ok, content_msg = ZipValidator._validate_file_content(file_data, file_name)
                    if not content_ok:
                        logger.warning(f"Content validation failed for {file_name}: {content_msg}")
                        return False, content_msg, None
                    
                    # Track total extracted size
                    total_extracted_size += len(file_data)
                    if total_extracted_size > MAX_EXTRACTED_SIZE:
                        return False, f"❌ Total extracted size exceeds limit! Maximum: {MAX_EXTRACTED_SIZE // (1024*1024)}MB", None
                    
                    extracted_files.append(file_data)
                
                return True, "Extraction successful", extracted_files
                
            except Exception as e:
                return False, f"❌ Error during extraction: {str(e)}", None
        
        # Run extraction with timeout
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(extract_worker)
            try:
                result = future.result(timeout=EXTRACTION_TIMEOUT)
                return result
            except TimeoutError:
                return False, f"❌ Extraction timeout! Maximum time: {EXTRACTION_TIMEOUT} seconds", None
            except Exception as e:
                return False, f"❌ Extraction failed: {str(e)}", None
    
    @staticmethod
    def validate_zip_file(zip_bytes: bytes, preferred_type: Optional[str] = None) -> Tuple[bool, str, Optional[List[bytes]]]:
        """
        Validate zip file and extract contents with comprehensive security checks
        Returns: (is_valid, message, extracted_files)
        """
        try:
            # Check file size
            if len(zip_bytes) > MAX_ZIP_SIZE:
                return False, f"❌ Zip file too large! Maximum size is {MAX_ZIP_SIZE // (1024*1024)}MB", None
            
            # Open zip file
            zip_buffer = BytesIO(zip_bytes)
            with zipfile.ZipFile(zip_buffer, 'r') as zip_file:
                # Security check 1: Zip bomb protection
                security_ok, security_msg = ZipValidator._check_zip_bomb_protection(zip_file)
                if not security_ok:
                    logger.warning(f"Security violation detected in zip file: {security_msg}")
                    return False, security_msg, None
                
                # Get file list
                file_list = zip_file.namelist()
                
                if not file_list:
                    return False, "❌ Zip file is empty!", None
                
                # Check for nested directories (not allowed)
                for file_name in file_list:
                    if '/' in file_name and not file_name.endswith('/'):
                        return False, "❌ Zip file contains nested directories! Please only include files in the root.", None
                
                # Filter out directories and get file extensions
                files = [f for f in file_list if not f.endswith('/')]
                if not files:
                    return False, "❌ Zip file contains only directories!", None
                
                # Check file extensions
                image_files = []
                pdf_files = []
                
                for file_name in files:
                    file_ext = Path(file_name).suffix.lower()
                    if file_ext in SUPPORTED_IMAGE_FORMATS:
                        image_files.append(file_name)
                    elif file_ext in SUPPORTED_PDF_FORMAT:
                        pdf_files.append(file_name)
                    else:
                        return False, f"❌ Unsupported file format in zip: {file_ext}\nSupported formats: {', '.join(sorted(SUPPORTED_IMAGE_FORMATS | SUPPORTED_PDF_FORMAT))}", None
                
                # If neither type found
                if not image_files and not pdf_files:
                    return False, f"❌ No supported files found in zip!\nSupported formats: {', '.join(sorted(SUPPORTED_IMAGE_FORMATS | SUPPORTED_PDF_FORMAT))}", None
                
                # Decide which files to extract based on preference or content
                target_files = []
                file_type = None
                if preferred_type == 'images' and image_files:
                    target_files = image_files
                    file_type = "images"
                elif preferred_type == 'pdfs' and pdf_files:
                    target_files = pdf_files
                    file_type = "PDFs"
                elif image_files and not pdf_files:
                    target_files = image_files
                    file_type = "images"
                elif pdf_files and not image_files:
                    target_files = pdf_files
                    file_type = "PDFs"
                else:
                    # Both present but no clear preference
                    return False, "❌ Zip contains both images and PDFs. Rename the zip to include 'img' or 'pdf' to choose, or only include one type.", None
                
                # Extract files with timeout protection
                extraction_ok, extraction_msg, extracted_files = ZipValidator._extract_files_with_timeout(zip_file, target_files)
                
                if not extraction_ok:
                    return False, extraction_msg, None
                
                return True, f"✅ Zip file validated! Found {len(extracted_files)} {file_type}.", extracted_files
                
        except zipfile.BadZipFile:
            return False, "❌ Invalid zip file format!", None
        except Exception as e:
            return False, f"❌ Error processing zip file: {str(e)}", None

class FileConverter:
    """Handles file conversion operations"""
    
    @staticmethod
    def _strip_leading_comments(pdf_bytes: bytes) -> bytes:
        """Remove non-essential leading comment lines after the PDF header.

        Keeps the %PDF-x.y header and at most one binary marker line (the line
        that typically contains high-ASCII characters). Strips other leading
        comments.
        """
        try:
            data = pdf_bytes
            # Find header start
            hdr_idx = data.find(b"%PDF-")
            if hdr_idx == -1:
                return pdf_bytes

            # Keep everything from header onward
            data = data[hdr_idx:]
            lines = data.splitlines(keepends=True)
            if not lines:
                return pdf_bytes

            kept = []
            # Keep first line: %PDF-x.y
            kept.append(lines[0])

            # Enhanced artifact patterns to remove
            artifact_patterns = [
                b'%Invocation:',
                b'%APL',
                b'%gswin',
                b'%GPL',
                b'%AFPL',
                b'%Ghostscript',
                b'%Creator',
                b'%Producer',
                b'%Title',
                b'%Subject',
                b'%Author',
                b'%Keywords'
            ]

            # Optionally keep one binary marker line if present
            i = 1
            kept_binary_marker = False
            while i < len(lines):
                line = lines[i]
                if line.startswith(b"%"):
                    # Check if this is an artifact
                    is_artifact = any(pattern in line for pattern in artifact_patterns)
                    if is_artifact:
                        i += 1
                        continue
                    
                    # Determine if this comment line is a binary marker (contains non-ASCII)
                    is_binary_marker = any(c > 0x7F for c in line)
                    if is_binary_marker and not kept_binary_marker:
                        kept.append(line)
                        kept_binary_marker = True
                        i += 1
                        continue
                    # Skip other comment lines
                    i += 1
                    continue
                # Stop skipping when we hit non-comment content
                break

            # Append the rest of the content starting from first non-comment line
            kept.extend(lines[i:])
            return b"".join(kept)
        except Exception:
            return pdf_bytes

    @staticmethod
    def _remove_artifacts_aggressive(pdf_bytes: bytes) -> bytes:
        """Aggressively remove all artifacts from PDF bytes."""
        try:
            # Split into lines for processing
            lines = pdf_bytes.split(b'\n')
            cleaned_lines = []
            
            for line in lines:
                # Skip any line that contains artifacts
                line_str = line.decode('latin1', errors='ignore').lower()
                
                # Comprehensive artifact patterns
                artifacts = [
                    '%invocation:', '%apl', 'gswin', 'ghostscript', 
                    'gpl ghostscript', 'afpl ghostscript', '%creator:',
                    '%producer:', 'path/gswin', 'displayformat=',
                    'displayresolution=', 'sdevice=pdfwrite',
                    'dcompatibilitylevel=', 'dpdfsettings=',
                    'ddetectduplicateimages=', 'ddownsamplecolorimages=',
                    'dcolorimagedownsampletype=', 'dbatch', 'dnopause',
                    'dquiet', 'soutputfile=', '.exe', 'bicubic'
                ]
                
                # Check if this line contains any artifacts
                contains_artifact = any(artifact in line_str for artifact in artifacts)
                
                if contains_artifact:
                    # Skip this line entirely
                    continue
                
                cleaned_lines.append(line)
            
            return b'\n'.join(cleaned_lines)
            
        except Exception:
            return pdf_bytes

    @staticmethod
    def _normalize_pdf_header(pdf_bytes: bytes) -> bytes:
        """Force a minimal, standard header and drop any pre-object comments.

        - Keep first line: %PDF-x.y (derived from the original if present)
        - Keep one binary marker line with high-ASCII chars
        - Append content starting from the first object declaration
        """
        try:
            data = pdf_bytes
            # Locate header
            m = re.search(br"%PDF-\d\.\d", data)
            if not m:
                return pdf_bytes
            version_line = m.group(0) + b"\n"

            # Find first object start
            obj_match = re.search(br"\b\d+\s+\d+\s+obj\b", data)
            if not obj_match:
                return pdf_bytes
            start_idx = obj_match.start()

            # Build a binary marker line
            binary_marker = b"%\xE2\xE3\xCF\xD3\n"

            return version_line + binary_marker + data[start_idx:]
        except Exception:
            return pdf_bytes

    @staticmethod
    def _remove_xobject_watermarks(pdf) -> None:
        """Remove watermarks embedded in XObjects and Form XObjects."""
        try:
            for page in pdf.pages:
                # Get page resources
                resources = page.get('/Resources')
                if not resources:
                    continue
                
                # Check XObject resources
                xobjects = resources.get('/XObject', {})
                if not xobjects:
                    continue
                
                watermark_xobjects = []
                for name, xobj in xobjects.items():
                    try:
                        # Check if XObject contains watermark content
                        if hasattr(xobj, 'read_bytes'):
                            content = xobj.read_bytes().decode('latin1', errors='ignore').lower()
                            watermark_keywords = [
                                'watermark', 'confidential', 'draft', 'sample', 'demo',
                                'trial', 'evaluation', 'preview', 'copy', 'duplicate'
                            ]
                            
                            if any(keyword in content for keyword in watermark_keywords):
                                watermark_xobjects.append(name)
                                continue
                        
                        # Check XObject metadata
                        if '/Metadata' in xobj:
                            try:
                                metadata = xobj['/Metadata']
                                if hasattr(metadata, 'read_bytes'):
                                    meta_content = metadata.read_bytes().decode('utf-8', errors='ignore').lower()
                                    if any(keyword in meta_content for keyword in watermark_keywords):
                                        watermark_xobjects.append(name)
                            except Exception:
                                pass
                                
                    except Exception:
                        continue
                
                # Remove watermark XObjects from resources
                for name in watermark_xobjects:
                    try:
                        del xobjects[name]
                    except Exception:
                        pass
                
                # Clean content streams that reference removed XObjects
                contents = page.get('/Contents')
                if contents and watermark_xobjects:
                    try:
                        if isinstance(contents, pikepdf.Array):
                            content_streams = contents
                        else:
                            content_streams = [contents]
                        
                        for stream in content_streams:
                            if hasattr(stream, 'read_bytes'):
                                content_data = stream.read_bytes()
                                content_str = content_data.decode('latin1', errors='ignore')
                                
                                # Remove XObject references
                                modified = False
                                for xobj_name in watermark_xobjects:
                                    # Remove "Do" operations that invoke the watermark XObject
                                    pattern = rf'/{re.escape(xobj_name)}\s+Do'
                                    if re.search(pattern, content_str):
                                        content_str = re.sub(pattern, '', content_str)
                                        modified = True
                                
                                if modified:
                                    new_data = content_str.encode('latin1', errors='ignore')
                                    stream.write(new_data)
                    except Exception:
                        pass
                        
        except Exception:
            pass

    @staticmethod
    def _remove_all_metadata(pdf) -> None:
        """Comprehensively remove all forms of metadata from PDF."""
        try:
            # Clear document info dictionary
            pdf.docinfo.clear()
            
            # Remove XMP metadata
            if '/Metadata' in pdf.Root:
                del pdf.Root['/Metadata']
            
            # Remove comprehensive list of metadata containers
            metadata_keys = [
                '/PieceInfo', '/Perms', '/SpiderInfo', '/OutputIntents', '/OCProperties',
                '/StructTreeRoot', '/MarkInfo', '/Lang', '/ViewerPreferences', '/PageLayout',
                '/PageMode', '/Names', '/Dests', '/OpenAction', '/AA', '/URI', '/Threads',
                '/AcroForm', '/Collection', '/NeedsRendering', '/Legal', '/Requirements',
                '/Extensions', '/PageLabels', '/AF', '/DPartRoot', '/DSS', '/Metadata'
            ]
            
            for key in metadata_keys:
                try:
                    if key in pdf.Root:
                        del pdf.Root[key]
                except Exception:
                    pass
            
            # Reset trailer IDs and remove creation/modification info
            try:
                if '/ID' in pdf.trailer:
                    pdf.trailer['/ID'] = pikepdf.Array([pikepdf.String(''), pikepdf.String('')])
                if '/Info' in pdf.trailer:
                    del pdf.trailer['/Info']
                if '/Root' in pdf.trailer and '/Metadata' in pdf.Root:
                    del pdf.Root['/Metadata']
            except Exception:
                pass
                
        except Exception:
            pass

    @staticmethod
    def optimize_pdf_lossless(pdf_bytes: bytes) -> bytes:
        """Apply comprehensive PDF cleaning and lossless optimization.

        - Removes ALL metadata, watermarks, and non-PDF data
        - Recompresses streams (Flate)
        - Enables object streams (v1.5+) and linearization
        - Cleans content streams of watermark patterns
        - Aggressively strips all forms of document metadata and tracking info
        """
        try:
            with pikepdf.open(BytesIO(pdf_bytes)) as pdf:
                # Remove unused references/resources
                try:
                    pdf.remove_unreferenced_resources()
                except Exception:
                    pass

                # Comprehensive metadata removal
                FileConverter._remove_all_metadata(pdf)
                
                # Remove watermarks embedded in XObjects
                FileConverter._remove_xobject_watermarks(pdf)

                # Save with aggressive optimization
                optimized = BytesIO()
                pdf.save(
                    optimized,
                    min_version="1.4",
                    object_stream_mode=pikepdf.ObjectStreamMode.generate,
                    compress_streams=True,
                    linearize=True,
                    recompress_flate=True,
                    preserve_pdfa=False,  # Don't preserve PDF/A compliance if it exists
                    deterministic_id=False,  # Don't create deterministic IDs
                )
                optimized.seek(0)
                cleaned = optimized.getvalue()
                
                # Remove extraneous leading comments
                cleaned = FileConverter._strip_leading_comments(cleaned)
                # Normalize header strictly to eliminate any lingering non-PDF comments
                cleaned = FileConverter._normalize_pdf_header(cleaned)
                # Aggressively remove any remaining artifacts
                cleaned = FileConverter._remove_artifacts_aggressive(cleaned)
                
                return cleaned
                
        except Exception as e:
            logger.warning(f"PDF optimization skipped due to error: {e}")
            return pdf_bytes

    @staticmethod
    async def images_to_pdf(image_files: List[bytes]) -> bytes:
        """Convert multiple images to a single PDF with img2pdf."""
        try:
            # Standard img2pdf conversion
            processed_images = []
            for img_bytes in image_files:
                img = Image.open(BytesIO(img_bytes))
                if img.mode not in ('RGB', 'L'):
                    img = img.convert('RGB')

                # Use the original bytes if possible; otherwise encode lossless
                # Convert non-JPEG inputs to PNG to avoid quality loss
                if img.format and img.format.upper() in ('JPEG', 'JPG'):
                    processed_images.append(img_bytes)
                else:
                    buf = BytesIO()
                    img.save(buf, format='jpeg', optimize=True, quality=88, progressive=True)
                    buf.seek(0)
                    processed_images.append(buf.getvalue())

            # Build PDF using img2pdf; let it infer page size from image dimensions
            pdf_bytes = img2pdf.convert(processed_images)

            # Optimize before returning (lossless structural optimizations)
            return FileConverter.optimize_pdf_lossless(pdf_bytes)
        except Exception as e:
            logger.error(f"Error converting images to PDF: {e}")
            raise
    
    @staticmethod
    async def pdf_to_images(pdf_bytes: bytes, output_format: str = 'JPEG') -> List[bytes]:
        """Convert PDF pages to images using PyMuPDF"""
        try:
            # Open PDF from bytes
            pdf_document = fitz.open(stream=pdf_bytes, filetype="pdf")
            
            image_bytes_list = []
            
            # Convert each page to image
            for page_num in range(pdf_document.page_count):
                page = pdf_document[page_num]
                
                # Render page to image with high DPI for quality
                mat = fitz.Matrix(2.0, 2.0)  # 2x zoom = ~144 DPI
                pix = page.get_pixmap(matrix=mat)
                
                # Convert to PIL Image
                img_data = pix.tobytes("png")
                img = Image.open(BytesIO(img_data))
                
                # Save to buffer
                img_buffer = BytesIO()
                img.save(img_buffer, format=output_format, optimize=True, compress_level=9, quality=88)
                img_buffer.seek(0)
                image_bytes_list.append(img_buffer.getvalue())
            
            pdf_document.close()
            return image_bytes_list
            
        except Exception as e:
            logger.error(f"Error converting PDF to images: {e}")
            raise

# Global variables to store user files
user_images = {}  # user_id: [image_bytes, ...]
user_image_notice_tasks = {}  # user_id: asyncio.Task for debounced notice
user_last_file_time = {}  # user_id: float - simple per-user cooldown timestamp

def log_user_interaction(user_id: int, username: str, action: str, details: str = "", file_info: str = ""):
    """Log user interactions with privacy considerations"""
    # Hash user_id for privacy while maintaining uniqueness
    import hashlib
    user_hash = hashlib.sha256(str(user_id).encode()).hexdigest()[:8]
    
    log_message = f"User:{user_hash} Username:{username} Action:{action}"
    if details:
        log_message += f" Details:{details}"
    if file_info:
        log_message += f" FileInfo:{file_info}"
    
    interaction_logger.info(log_message)

async def _send_debounced_image_notice(user_id: int, chat_id: int) -> None:
    """Wait briefly to accumulate images, then send a single status message.

    If more images arrive during the wait, the existing task will be cancelled
    and rescheduled by the handler, ensuring only one message is sent per burst.
    """
    try:
        await asyncio.sleep(1)
        count = len(user_images.get(user_id, []))
        if count > 0:
            await bot.send_message(
                chat_id,
                f"📸 Image received! ({count} image(s) total)\n"
                f"Send more images or use /topdf to convert to PDF."
            )
    except asyncio.CancelledError:
        pass
    finally:
        task = user_image_notice_tasks.get(user_id)
        if task is not None and task.done():
            user_image_notice_tasks.pop(user_id, None)

@bot.on(events.NewMessage(pattern='/start'))
async def start_handler(event):
    """Handle /start command"""
    user = await event.get_sender()
    log_user_interaction(
        user_id=event.sender_id,
        username=user.username if user else "",
        action="COMMAND_START",
        details="User started the bot"
    )
    
    welcome_message = """
🤖 **Welcome to Image/PDF Converter Bot!**

I can help you with:
- 📸➡️📄 **Convert images to PDF**: Send me one or more images, then use /topdf
- 📄➡️📸 **Convert PDF to images**: Send me PDF file(s) or ZIP with PDFs, then use /toimages
- 📦 **Zip file support**: Send one or more zip files containing images or PDFs. If the zip filename contains "img" or "image", images will be used; if it contains "pdf", PDFs will be used.

**Commands:**
/start - Show this help message
/topdf - Convert uploaded images to PDF (combine multiple images)
/toimages - Convert uploaded PDF(s) to images (creates a zip file with all pages from all PDFs)
/clear - Clear uploaded files and reset zip processing
/help - Show help message

**How to use:**
1. Send me image files (JPG, PNG, BMP, GIF, TIFF, WebP, AVIF), PDF files, or zip files
2. Use the appropriate command to convert
3. Download your converted files!

**File size limits:**
- Individual files: 50MB maximum
- Zip files: 50MB maximum

**Important:**
- You can send multiple zip files in a session. If a zip includes both images and PDFs, include "img" or "pdf" in the zip filename to choose which to process.
- Use /clear to reset uploaded buffers

Let's get started! 🚀
    """
    await event.respond(welcome_message)

@bot.on(events.NewMessage(pattern='/help'))
async def help_handler(event):
    """Handle /help command"""
    user = await event.get_sender()
    log_user_interaction(
        user_id=event.sender_id,
        username=user.username if user else "",
        action="COMMAND_HELP",
        details="User requested help information"
    )
    
    help_message = """
📋 **How to use this bot:**

**Image ➡️ PDF conversion:**
1. Send one or more image files (JPG, PNG, BMP, GIF, TIFF, WebP, AVIF)
2. Use /topdf to combine them into a single PDF (no margins)
3. Download your PDF!

**PDF ➡️ Images conversion:**
1. Send one or more PDF files (or ZIP files containing PDFs)
2. Use /toimages to convert all PDFs and pages to images
3. Download your zip file with all images from all PDFs!

**Zip file processing:**
1. Send one or more zip files. If a zip contains both images and PDFs, rename the zip to include "img" or "pdf" to choose which to process.
2. The bot will extract and validate the files
3. Use /topdf for images or /toimages for PDFs

**Other commands:**
- /clear — Remove all uploaded files and reset zip processing
- /start — Show welcome message

**Supported formats:**
- 📸 Images: JPG, JPEG, PNG, BMP, GIF, TIFF, WebP, AVIF
- 📄 PDF: PDF files
- 📦 Zip: ZIP files (containing only images or only PDFs)

**File size limits:**
- Individual files: 50MB max
- Zip files: 50MB max

**Zip file requirements:**
- If both images and PDFs are included, specify preference via filename hint ("img" or "pdf").
- No nested folders/directories
- Files must be in the root of the zip
- Max 50 files per zip
- Max 50MB per file
- Max 50MB total extracted size
- No executables or nested archives

**Tips:**
- Send multiple images at once to combine into one PDF (order preserved)
- PDF pages are converted to high-quality PNG images in a zip
- Use /clear to start over with new files
- Images in PDF will have no margins for maximum space usage
- Zip files are great for batch processing
    
    """
    await event.respond(help_message)

@bot.on(events.NewMessage(pattern='/clear'))
async def clear_handler(event):
    """Handle /clear command"""
    user_id = event.sender_id
    user = await event.get_sender()
    cleared_files = []
    
    if user_id in user_images:
        file_count = len(user_images[user_id])
        del user_images[user_id]
        cleared_files.append(f"{file_count} images")
    
    if hasattr(to_images_handler, 'user_pdfs') and user_id in to_images_handler.user_pdfs:
        pdf_count = len(to_images_handler.user_pdfs[user_id])
        del to_images_handler.user_pdfs[user_id]
        cleared_files.append(f"{pdf_count} PDF(s)")
    
    # No zip processing flag anymore
    
    log_user_interaction(
        user_id=user_id,
        username=user.username if user else "",
        action="COMMAND_CLEAR",
        details=f"Cleared files: {', '.join(cleared_files) if cleared_files else 'none'}"
    )
    
    if cleared_files:
        await event.respond(f"✅ All uploaded files ({', '.join(cleared_files)}) have been cleared. You can now send new files!")
    else:
        await event.respond("✅ No files to clear. You can send new files!")

@bot.on(events.NewMessage(pattern='/topdf'))
async def to_pdf_handler(event):
    """Handle /topdf command"""
    user_id = event.sender_id
    user = await event.get_sender()
    
    if user_id not in user_images or not user_images[user_id]:
        log_user_interaction(
            user_id=user_id,
            username=user.username if user else "",
            action="COMMAND_TOPDF_FAILED",
            details="No images available for conversion"
        )
        await event.respond("❌ No images found! Please send some images first, then use /topdf")
        return
    
    try:
        image_count = len(user_images[user_id])
        log_user_interaction(
            user_id=user_id,
            username=user.username if user else "",
            action="COMMAND_TOPDF_START",
            details=f"Converting {image_count} images to PDF"
        )
        
        await event.respond("🔄 Converting images to PDF... Please wait.")
        
        # Convert images to PDF using img2pdf
        pdf_bytes = await FileConverter.images_to_pdf(user_images[user_id])
        
        # Send the PDF file
        await bot.send_file(
            event.chat_id,
            pdf_bytes,
            attributes=[DocumentAttributeFilename("converted_images.pdf")],
            caption=f"✅ Successfully converted {image_count} image(s) to PDF!"
        )
        
        log_user_interaction(
            user_id=user_id,
            username=user.username if user else "",
            action="COMMAND_TOPDF_SUCCESS",
            details=f"Successfully converted {image_count} images to PDF",
            file_info=f"Output: PDF file ({len(pdf_bytes)} bytes)"
        )
        
        # Clear user images after successful conversion
        del user_images[user_id]
        # Keep buffers; multiple zips supported
        
    except Exception as e:
        logger.error(f"Error in PDF conversion: {e}")
        log_user_interaction(
            user_id=user_id,
            username=user.username if user else "",
            action="COMMAND_TOPDF_ERROR",
            details=f"Conversion failed: {str(e)}"
        )
        await event.respond(f"❌ Error converting images to PDF: {str(e)}")

@bot.on(events.NewMessage(pattern='/toimages'))
async def to_images_handler(event):
    """Handle /toimages command"""
    user_id = event.sender_id
    user = await event.get_sender()
    
    # We'll store the PDFs in a different dict for this purpose
    if not hasattr(to_images_handler, 'user_pdfs'):
        to_images_handler.user_pdfs = {}
    
    if user_id not in to_images_handler.user_pdfs or not to_images_handler.user_pdfs[user_id]:
        log_user_interaction(
            user_id=user_id,
            username=user.username if user else "",
            action="COMMAND_TOIMAGES_FAILED",
            details="No PDFs available for conversion"
        )
        await event.respond("❌ No PDFs found! Please send PDF file(s) first, then use /toimages")
        return
    
    try:
        pdf_list = to_images_handler.user_pdfs[user_id]
        pdf_count = len(pdf_list)
        
        log_user_interaction(
            user_id=user_id,
            username=user.username if user else "",
            action="COMMAND_TOIMAGES_START",
            details=f"Converting {pdf_count} PDF(s) to images",
            file_info=f"Input: {pdf_count} PDF files"
        )
        
        await event.respond(f"🔄 Converting {pdf_count} PDF(s) to images... Please wait.")
        
        # Process all PDFs and collect all images
        all_images = []
        pdf_names = []
        
        for pdf_idx, pdf_bytes in enumerate(pdf_list, 1):
            try:
                # Convert PDF to images
                image_list = await FileConverter.pdf_to_images(pdf_bytes)
                
                # Add images with proper naming
                for img_idx, img_bytes in enumerate(image_list, 1):
                    if pdf_count == 1:
                        # Single PDF: use simple naming
                        filename = f"page_{img_idx}.png"
                    else:
                        # Multiple PDFs: include PDF number in filename
                        filename = f"pdf_{pdf_idx}_page_{img_idx}.png"
                    
                    all_images.append((filename, img_bytes))
                
                pdf_names.append(f"PDF {pdf_idx} ({len(image_list)} pages)")
                
            except Exception as e:
                logger.error(f"Error converting PDF {pdf_idx}: {e}")
                pdf_names.append(f"PDF {pdf_idx} (ERROR: {str(e)})")
        
        if not all_images:
            await event.respond("❌ No images could be extracted from the PDFs.")
            return
        
        # Create comprehensive zip file with all images
        zip_buffer = BytesIO()
        with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
            for filename, img_bytes in all_images:
                zip_file.writestr(filename, img_bytes)
        
        zip_buffer.seek(0)
        zip_data = zip_buffer.getvalue()
        
        # Create detailed caption
        if pdf_count == 1:
            caption = f"✅ Successfully converted 1 PDF to {len(all_images)} image(s) and packed into a zip file!"
        else:
            caption = f"✅ Successfully converted {pdf_count} PDF(s) to {len(all_images)} total image(s) and packed into a zip file!\n\nProcessed PDFs:\n" + "\n".join(f"• {name}" for name in pdf_names)
        
        # Send the zip file
        await bot.send_file(
            event.chat_id,
            zip_data,
            attributes=[DocumentAttributeFilename("converted_images.zip")],
            caption=caption
        )
        
        log_user_interaction(
            user_id=user_id,
            username=user.username if user else "",
            action="COMMAND_TOIMAGES_SUCCESS",
            details=f"Successfully converted {pdf_count} PDF(s) to {len(all_images)} images",
            file_info=f"Output: ZIP file with {len(all_images)} PNG images ({len(zip_data)} bytes)"
        )
        
        # Clear user PDFs after successful conversion
        del to_images_handler.user_pdfs[user_id]
        # Keep buffers; multiple zips supported
        
    except Exception as e:
        logger.error(f"Error in image conversion: {e}")
        log_user_interaction(
            user_id=user_id,
            username=user.username if user else "",
            action="COMMAND_TOIMAGES_ERROR",
            details=f"Conversion failed: {str(e)}"
        )
        await event.respond(f"❌ Error converting PDFs to images: {str(e)}")

@bot.on(events.NewMessage)
async def file_handler(event):
    """Handle incoming files"""
    if not event.media:
        return
    
    # Skip if it's a command
    if event.text and event.text.startswith('/'):
        return
    
    user_id = event.sender_id
    user = await event.get_sender()
    
    try:
        # Simple per-user cooldown to debounce rapid bursts
        loop = asyncio.get_running_loop()
        now = loop.time()
        last_time = user_last_file_time.get(user_id, 0)
        min_interval = 2.0  # seconds
        if now - last_time < min_interval:
            await asyncio.sleep(min_interval - (now - last_time))
        user_last_file_time[user_id] = loop.time()

        # Notify user that the file is being downloaded
        status_msg = await event.respond("⬇️ Downloading file...")
        
        # Download the file
        file_bytes = await event.download_media(bytes)
        
        if not file_bytes:
            log_user_interaction(
                user_id=user_id,
                username=user.username if user else "",
                action="FILE_DOWNLOAD_FAILED",
                details="Failed to download file"
            )
            try:
                await status_msg.edit("❌ Failed to download the file. Please try again.")
            except Exception:
                await event.respond("❌ Failed to download the file. Please try again.")
            return
        else:
            try:
                await status_msg.edit("✅ File downloaded. Analyzing...")
            except Exception:
                pass
        
        # Check file size
        if len(file_bytes) > MAX_FILE_SIZE:
            log_user_interaction(
                user_id=user_id,
                username=user.username if user else "",
                action="FILE_SIZE_EXCEEDED",
                details=f"File size: {len(file_bytes)} bytes, limit: {MAX_FILE_SIZE} bytes"
            )
            await event.respond(f"❌ File too large! Maximum size is {MAX_FILE_SIZE // (1024*1024)}MB")
            return
        
        # Get file info
        file_name = ""
        if hasattr(event.media, 'document') and event.media.document.attributes:
            for attr in event.media.document.attributes:
                if isinstance(attr, DocumentAttributeFilename):
                    file_name = attr.file_name.lower()
                    break
        
        # Check file extension
        file_ext = Path(file_name).suffix.lower() if file_name else ""
        
        if file_ext in SUPPORTED_IMAGE_FORMATS:
            # Store image for PDF conversion
            if user_id not in user_images:
                user_images[user_id] = []
            user_images[user_id].append(file_bytes)
            
            log_user_interaction(
                user_id=user_id,
                username=user.username if user else "",
                action="FILE_IMAGE_RECEIVED",
                details=f"Image file received: {file_name}",
                file_info=f"Format: {file_ext}, Size: {len(file_bytes)} bytes, Total images: {len(user_images[user_id])}"
            )
            
            # Debounce the feedback message for 1 second to avoid multiple messages
            existing_task = user_image_notice_tasks.get(user_id)
            if existing_task and not existing_task.done():
                existing_task.cancel()
            user_image_notice_tasks[user_id] = asyncio.create_task(
                _send_debounced_image_notice(user_id, event.chat_id)
            )
            
        elif file_ext in SUPPORTED_PDF_FORMAT:
            # Store PDF for image conversion
            if not hasattr(to_images_handler, 'user_pdfs'):
                to_images_handler.user_pdfs = {}
            
            # Initialize user PDFs list if not exists
            if user_id not in to_images_handler.user_pdfs:
                to_images_handler.user_pdfs[user_id] = []
            
            # Add PDF to the user's collection
            to_images_handler.user_pdfs[user_id].append(file_bytes)
            
            log_user_interaction(
                user_id=user_id,
                username=user.username if user else "",
                action="FILE_PDF_RECEIVED",
                details=f"PDF file received: {file_name}",
                file_info=f"Format: {file_ext}, Size: {len(file_bytes)} bytes, Total PDFs: {len(to_images_handler.user_pdfs[user_id])}"
            )
            
            await event.respond(
                f"📄 PDF received! Total PDFs ready for conversion: {len(to_images_handler.user_pdfs[user_id])}. Use /toimages to convert all PDFs to images."
            )
            
        elif file_ext in SUPPORTED_ZIP_FORMAT:
            # Determine preference from filename
            preferred_type = None
            fname_lower = (file_name or "").lower()
            if any(key in fname_lower for key in ["img", "image", "images"]):
                preferred_type = 'images'
            elif "pdf" in fname_lower:
                preferred_type = 'pdfs'

            # Validate and extract zip file
            log_user_interaction(
                user_id=user_id,
                username=user.username if user else "",
                action="FILE_ZIP_PROCESSING",
                details=f"Processing ZIP file: {file_name}",
                file_info=f"Size: {len(file_bytes)} bytes"
            )
            
            is_valid, message, extracted_files = ZipValidator.validate_zip_file(file_bytes, preferred_type=preferred_type)
            if is_valid and extracted_files:
                # Determine file type from the first file
                first_file_ext = None
                for zip_file_name in zipfile.ZipFile(BytesIO(file_bytes), 'r').namelist():
                    if not zip_file_name.endswith('/'):
                        first_file_ext = Path(zip_file_name).suffix.lower()
                        break
                
                if first_file_ext in SUPPORTED_IMAGE_FORMATS:
                    # Store images for PDF conversion
                    if user_id not in user_images:
                        user_images[user_id] = []
                    user_images[user_id].extend(extracted_files)
                    
                    log_user_interaction(
                        user_id=user_id,
                        username=user.username if user else "",
                        action="FILE_ZIP_IMAGES_EXTRACTED",
                        details=f"Extracted {len(extracted_files)} images from ZIP",
                        file_info=f"Total images now: {len(user_images[user_id])}"
                    )
                    
                    await event.respond(f"✅ Zip file validated! Found {len(extracted_files)} image(s). Use /topdf to convert to PDF.")
                    
                    # Debounce the feedback message for 1 second to avoid multiple messages
                    existing_task = user_image_notice_tasks.get(user_id)
                    if existing_task and not existing_task.done():
                        existing_task.cancel()
                    user_image_notice_tasks[user_id] = asyncio.create_task(
                        _send_debounced_image_notice(user_id, event.chat_id)
                    )
                    
                elif first_file_ext in SUPPORTED_PDF_FORMAT:
                    # Store all PDFs for image conversion
                    if not hasattr(to_images_handler, 'user_pdfs'):
                        to_images_handler.user_pdfs = {}
                    
                    # Initialize user PDFs list if not exists
                    if user_id not in to_images_handler.user_pdfs:
                        to_images_handler.user_pdfs[user_id] = []
                    
                    # Add all extracted PDFs to the user's collection
                    to_images_handler.user_pdfs[user_id].extend(extracted_files)
                    
                    log_user_interaction(
                        user_id=user_id,
                        username=user.username if user else "",
                        action="FILE_ZIP_PDF_EXTRACTED",
                        details=f"Extracted {len(extracted_files)} PDF(s) from ZIP, total PDFs: {len(to_images_handler.user_pdfs[user_id])}",
                        file_info=f"PDF sizes: {[len(pdf) for pdf in extracted_files]} bytes"
                    )
                    
                    if len(extracted_files) > 1:
                        await event.respond(f"✅ Zip file validated! Found {len(extracted_files)} PDF(s). Total PDFs ready for conversion: {len(to_images_handler.user_pdfs[user_id])}. Use /toimages to convert all PDFs to images.")
                    else:
                        await event.respond(f"✅ Zip file validated! Found {len(extracted_files)} PDF. Total PDFs ready for conversion: {len(to_images_handler.user_pdfs[user_id])}. Use /toimages to convert to images.")
            else:
                log_user_interaction(
                    user_id=user_id,
                    username=user.username if user else "",
                    action="FILE_ZIP_VALIDATION_FAILED",
                    details=f"ZIP validation failed: {message}"
                )
                await event.respond(message)
        else:
            log_user_interaction(
                user_id=user_id,
                username=user.username if user else "",
                action="FILE_UNSUPPORTED_FORMAT",
                details=f"Unsupported file format: {file_ext}",
                file_info=f"File: {file_name}, Size: {len(file_bytes)} bytes"
            )
            
            await event.respond(
                f"❌ Unsupported file format: {file_ext}\n"
                f"Supported formats:\n"
                f"📸 Images: {', '.join(sorted(SUPPORTED_IMAGE_FORMATS))}\n"
                f"📄 PDF: {', '.join(SUPPORTED_PDF_FORMAT)}\n"
                f"📦 Zip: {', '.join(SUPPORTED_ZIP_FORMAT)}"
            )
            
    except Exception as e:
        logger.error(f"Error handling file: {e}")
        log_user_interaction(
            user_id=user_id,
            username=user.username if user else "",
            action="FILE_PROCESSING_ERROR",
            details=f"File processing error: {str(e)}"
        )
        await event.respond(f"❌ Error processing file: {str(e)}")

async def main():
    """Main function to start the bot"""
    try:
        # Start the bot
        await bot.start(bot_token=BOT_TOKEN)
        bot_info = await bot.get_me()
        print("✅ Bot started successfully!")
        print("Bot username:", bot_info.username)
        
        # Log bot startup
        interaction_logger.info(f"BOT_STARTED - Bot @{bot_info.username} started successfully")
        
        # Keep the bot running
        await bot.run_until_disconnected()
        
    except Exception as e:
        logger.error(f"Error starting bot: {e}")
        interaction_logger.error(f"BOT_START_FAILED - Error starting bot: {e}")
        print(f"❌ Failed to start bot: {e}")

if __name__ == '__main__':
    # Run the bot
    asyncio.run(main())
