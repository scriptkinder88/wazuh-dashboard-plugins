/*
 * The part of the report printer the SCA report uses: content blocks, simple tables and the PDF
 * itself, built with pdfmake and its bundled Roboto font. The PDF is returned as a Buffer.
 */
import { REPORTS_PRIMARY_COLOR } from '../../../common/sca/report-style';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const PdfPrinter = require('pdfmake/src/printer');

export interface ReportLogger {
  debug: (message: string) => void;
}

const COLORS = { PRIMARY: REPORTS_PRIMARY_COLOR };

const pageConfiguration = ({ pageHeader, pageFooter }: { pageHeader: string; pageFooter: string }) => ({
  defaultStyle: { font: 'Roboto' },
  styles: {
    h1: { fontSize: 22, color: COLORS.PRIMARY },
    h2: { fontSize: 18, color: COLORS.PRIMARY },
    h3: { fontSize: 16, color: COLORS.PRIMARY },
    h4: { fontSize: 14, color: COLORS.PRIMARY },
    standard: { color: '#333' },
    whiteColorFilters: { color: '#FFF', fontSize: 14 },
    whiteColor: { color: '#FFF' },
  },
  pageMargins: [40, 80, 40, 80],
  header: {
    margin: [40, 30, 40, 0],
    text: pageHeader,
    alignment: 'right',
    color: COLORS.PRIMARY,
  },
  content: [],
  footer(currentPage: number, pageCount: number) {
    return {
      columns: [
        { text: pageFooter, color: COLORS.PRIMARY, margin: [40, 40, 0, 0] },
        {
          text: `Page ${currentPage} of ${pageCount}`,
          alignment: 'right',
          margin: [0, 40, 40, 0],
          color: COLORS.PRIMARY,
          width: 'auto',
        },
      ],
    };
  },
});

/** Roboto from pdfmake's own font bundle, so no font file has to be shipped. */
const loadFonts = () => {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const bundle = require('pdfmake/build/vfs_fonts.js');
  const vfs = (bundle.pdfMake || bundle).vfs || bundle;
  const font = (name: string) => Buffer.from(vfs[name], 'base64');
  return {
    Roboto: {
      normal: font('Roboto-Regular.ttf'),
      bold: font('Roboto-Medium.ttf'),
      italics: font('Roboto-Italic.ttf'),
      bolditalics: font('Roboto-MediumItalic.ttf'),
    },
  };
};

export class ReportPrinter {
  private _content: any[] = [];
  private _printer: any;

  constructor(
    public logger: ReportLogger,
    private options: { header?: string; footer?: string } = {},
  ) {
    this._printer = new PdfPrinter(loadFonts());
  }

  private processLongText(text: string, maxLength: number = 60): string {
    if (!text || typeof text !== 'string') {
      return text || '-';
    }

    if (text.length <= maxLength) {
      return text;
    }

    const words = text.split(' ');
    const lines: string[] = [];
    let currentLine = '';

    for (const word of words) {
      if (
        currentLine.length + (currentLine.length > 0 ? 1 : 0) + word.length >
        maxLength
      ) {
        if (currentLine.length > 0) {
          lines.push(currentLine);
          currentLine = '';
        }

        if (word.length > maxLength) {
          const chunks = [];
          for (let i = 0; i < word.length; i += maxLength) {
            chunks.push(word.slice(i, i + maxLength));
          }
          for (let i = 0; i < chunks.length - 1; i++) {
            lines.push(chunks[i]);
          }
          currentLine = chunks[chunks.length - 1];
        } else {
          currentLine = word;
        }
      } else {
        if (currentLine.length > 0) {
          currentLine += ' ' + word;
        } else {
          currentLine = word;
        }
      }
    }

    if (currentLine.length > 0) {
      lines.push(currentLine);
    }

    return lines.join('\n');
  }
  addContent(...content: any) {
    this._content.push(...content);
    return this;
  }
  addSimpleTable({
    columns,
    items,
    title,
    widths: requestedWidths,
    fontSize = 8,
    maxTextLength = 60,
    margin,
    cellPadding,
  }: {
    columns: { id: string; label: string }[];
    title?: string | { text: string; style: string };
    items: any[];
    widths?: Array<number | string>;
    fontSize?: number;
    maxTextLength?: number;
    margin?: number[];
    cellPadding?: number;
  }) {
    if (title) {
      this.addContent(
        typeof title === 'string' ? { text: title, style: 'h4' } : title,
      ).addNewLine();
    }

    if (!items || !items.length) {
      this.addContent({
        text: 'No results match your search criteria',
        style: 'standard',
      });
      return this;
    }

    const tableHeader = columns.map(column => {
      return { text: column.label, style: 'whiteColor', border: [0, 0, 0, 0] };
    });

    const tableRows = items.map(item => {
      return columns.map(column => {
        const cellValue = item[column.id];
        return {
          text: this.processLongText(
            typeof cellValue !== 'undefined' ? String(cellValue) : '-',
            maxTextLength,
          ),
          style: 'standard',
        };
      });
    });

    let widths: Array<number | string> = [];

    if (
      Array.isArray(requestedWidths) &&
      requestedWidths.length === columns.length
    ) {
      widths = requestedWidths;
    } else {
      // 385 is the max initial width per column in portrait reports.
      let totalLength = columns.length - 1;
      const widthColumn = 385 / totalLength;
      let totalWidth = totalLength * widthColumn;

      for (let step = 0; step < columns.length - 1; step++) {
        const columnLength = this.getColumnWidth(
          columns[step],
          tableRows,
          step,
        );

        if (columnLength <= Math.round(totalWidth / totalLength)) {
          widths.push(columnLength);
          totalWidth -= columnLength;
        } else {
          widths.push(Math.round(totalWidth / totalLength));
          totalWidth -= Math.round(totalWidth / totalLength);
        }
        totalLength--;
      }
      widths.push('*');
    }

    const compactPadding =
      typeof cellPadding === 'number'
        ? {
            paddingLeft: () => cellPadding,
            paddingRight: () => cellPadding,
            paddingTop: () => cellPadding,
            paddingBottom: () => cellPadding,
          }
        : {};

    this.addContent({
      fontSize,
      ...(Array.isArray(margin) ? { margin } : {}),
      table: {
        headerRows: 1,
        widths,
        body: [tableHeader, ...tableRows],
      },
      layout: {
        fillColor: i => (i === 0 ? COLORS.PRIMARY : null),
        hLineColor: () => COLORS.PRIMARY,
        hLineWidth: () => 1,
        vLineWidth: () => 0,
        ...compactPadding,
      },
    }).addNewLine();
    return this;
  }

  addNewLine() {
    return this.addContent({ text: '\n' });
  }

  addContentWithNewLine(title: any) {
    return this.addContent(title).addNewLine();
  }

  getColumnWidth(column, tableRows, index) {
    const widthCharacter = 5; //min width per character

    //Get the longest row value
    const maxRowLength = tableRows.reduce((maxLength, row) => {
      return row[index].text.length > maxLength
        ? row[index].text.length
        : maxLength;
    }, 0);

    //Get column name length
    const headerLength = column.label.length;

    //Use the longest to get the column width
    const maxLength = maxRowLength > headerLength ? maxRowLength : headerLength;

    return maxLength * widthCharacter;
  }

  /** The finished PDF. */
  print(): Promise<Buffer> {
    return new Promise((resolve, reject) => {
      try {
        const document = this._printer.createPdfKitDocument({
          ...pageConfiguration({
            pageHeader: this.options.header || '',
            pageFooter: this.options.footer || '',
          }),
          content: this._content,
        });
        const chunks: Buffer[] = [];
        document.on('data', (chunk: Buffer) => chunks.push(chunk));
        document.on('error', reject);
        document.on('end', () => resolve(Buffer.concat(chunks)));
        document.end();
      } catch (error) {
        reject(error);
      }
    });
  }
}
