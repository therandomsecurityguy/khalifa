import { fireEvent, render, screen } from '@testing-library/react';
import { Tooltip } from './tooltip';

describe('Tooltip', () => {
  it('shows the full text on hover and hides it on leave', () => {
    render(<Tooltip content="a long reason that would be cut off under the badge">x</Tooltip>);
    const trigger = screen.getByText('x');

    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
    fireEvent.mouseEnter(trigger);
    expect(screen.getByRole('tooltip')).toHaveTextContent(
      'a long reason that would be cut off under the badge'
    );
    expect(trigger).toHaveAttribute('aria-describedby', screen.getByRole('tooltip').id);
    fireEvent.mouseLeave(trigger);
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
  });

  it('opens on keyboard focus and closes on Escape', () => {
    render(<Tooltip content="reason">x</Tooltip>);
    const trigger = screen.getByText('x');

    fireEvent.focus(trigger);
    expect(screen.getByRole('tooltip')).toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
  });

  it('stays inside the viewport near the right edge', () => {
    render(<Tooltip content="reason">x</Tooltip>);
    const trigger = screen.getByText('x');
    trigger.getBoundingClientRect = () =>
      ({
        left: window.innerWidth - 20,
        top: 100,
        bottom: 120,
        right: window.innerWidth,
      }) as DOMRect;

    fireEvent.mouseEnter(trigger);
    const left = parseFloat(screen.getByRole('tooltip').style.left);
    expect(left + 320).toBeLessThanOrEqual(window.innerWidth);
  });
});
