import { fireEvent, render, screen, within } from '@testing-library/react';
import { ListDialog } from './list-dialog';

const rows = [
  { id: 'arn:aws:s3:::alpha', name: 'alpha', href: '/resources?arn=a', detail: '111122223333' },
  { id: 'arn:aws:s3:::beta', name: 'beta', href: '/resources?arn=b', detail: '444455556666' },
];

describe('ListDialog', () => {
  it('renders nothing without rows', () => {
    const { container } = render(
      <ListDialog title="Empty" description="none" detailLabel="Account" rows={[]} total={0} />
    );
    expect(container).toBeEmptyDOMElement();
  });

  it('opens a searchable list and closes it', () => {
    render(
      <ListDialog
        title="Buckets"
        description="2 buckets"
        detailLabel="Account"
        rows={rows}
        total={2}
      />
    );
    expect(screen.queryByRole('dialog')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Show →' }));
    const dialog = screen.getByRole('dialog', { name: 'Buckets' });
    expect(within(dialog).getAllByRole('link')).toHaveLength(2);

    fireEvent.change(within(dialog).getByLabelText('Search'), { target: { value: '4444' } });
    expect(within(dialog).getByRole('link', { name: 'beta' })).toBeInTheDocument();
    expect(within(dialog).queryByRole('link', { name: 'alpha' })).toBeNull();

    fireEvent.change(within(dialog).getByLabelText('Search'), { target: { value: 'nope' } });
    expect(within(dialog).getByText('Nothing matches that search.')).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('says when the list was capped and renders names as text', () => {
    render(
      <ListDialog
        title="Capped"
        description="many"
        detailLabel="Account"
        rows={[{ ...rows[0], name: '<img src=x onerror=alert(1)>' }]}
        total={600}
      />
    );
    fireEvent.click(screen.getByRole('button', { name: 'Show →' }));
    const dialog = screen.getByRole('dialog', { name: 'Capped' });
    expect(within(dialog).getByText('Showing the first 1 of 600.')).toBeInTheDocument();
    expect(dialog.querySelector('img')).toBeNull();
  });
});
