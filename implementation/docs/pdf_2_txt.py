import PyPDF2
import argparse
def pdf_to_text(file_path, output_txt):
    try:
        # Open the PDF file in read-binary mode
        with open(file_path, 'rb') as pdf_file:
            # Create a PDF reader object
            reader = PyPDF2.PdfReader(pdf_file)
            
            # Initialize an empty string to store text
            full_text = []
            
            # Loop through each page and extract text
            for page_num in range(len(reader.pages)):
                page = reader.pages[page_num]
                text = page.extract_text()
                if text:
                    full_text.append(text)
            
            # Join all pages and save to a .txt file
            with open(output_txt, 'w', encoding='utf-8') as f:
                f.write("\n\n".join(full_text))
                
        print(f"Success! Text saved to {output_txt}")

    except Exception as e:
        print(f"An error occurred: {e}")
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='Convert PDF to Text')
    parser.add_argument('pdf_path', help='Path to the PDF file')
    parser.add_argument('output_txt', help='Path to the output text file')
    args = parser.parse_args()
    pdf_to_text(args.pdf_path, args.output_txt)