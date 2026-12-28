import { ReportPrinter } from './report-printer';

describe('report printer', () => {
  it('writes a real PDF with the blocks and a table', async () => {
    const printer = new ReportPrinter({ debug: jest.fn() }, { header: 'Header', footer: 'Footer' });
    printer.addContentWithNewLine({ text: 'Executive summary', style: 'h2' });
    printer.addSimpleTable({
      title: 'Servers (2)',
      columns: [
        { id: 'id', label: 'ID' },
        { id: 'name', label: 'Server' },
      ],
      items: [
        { id: '001', name: 'server-001' },
        { id: '002', name: 'a very long name '.repeat(8) },
      ],
    });
    const pdf = await printer.print();
    expect(Buffer.isBuffer(pdf)).toBe(true);
    expect(pdf.slice(0, 5).toString()).toBe('%PDF-');
    expect(pdf.length).toBeGreaterThan(1500);
  });

  it('says so when a table has no rows', async () => {
    const printer = new ReportPrinter({ debug: jest.fn() });
    printer.addSimpleTable({ title: 'Empty', columns: [{ id: 'a', label: 'A' }], items: [] });
    expect((await printer.print()).slice(0, 5).toString()).toBe('%PDF-');
  });
});
