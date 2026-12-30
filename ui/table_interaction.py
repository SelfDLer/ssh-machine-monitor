import tkinter as tk
from tkinter import ttk

from core.platform_utils import IS_MACOS, UI_FONT

class TableInteractionMixin:
    def _on_mousewheel(self, event, horizontal=False):
        delta = getattr(event, "delta", 0)
        if not delta:
            return None
        try:
            target = event.widget.winfo_containing(event.x_root, event.y_root)
        except Exception:
            target = None
        if target is None:
            target = event.widget
        if target is None:
            return None
        if isinstance(target, (ttk.Combobox, ttk.Spinbox)) or "popdown" in str(target).lower():
            return None

        if IS_MACOS and abs(delta) < 120:
            step = -int(delta)
            scroll_units = lambda widget: step
        else:
            step = -int(delta / 120) if abs(delta) >= 120 else (-1 if delta > 0 else 1)
            scroll_units = lambda widget: step * (2 if isinstance(widget, tk.Canvas) else 3)
        cur = target
        while cur is not None:
            if isinstance(cur, (ttk.Combobox, ttk.Spinbox)) or "popdown" in str(cur).lower():
                return None
            if isinstance(cur, (ttk.Treeview, tk.Listbox, tk.Text, tk.Canvas)):
                try:
                    if horizontal:
                        first, last = cur.xview()
                        if last - first < 0.9999:
                            cur.xview_scroll(step if (IS_MACOS and abs(delta) < 120) else step * 3, "units")
                            return "break"
                    else:
                        if isinstance(cur, tk.Canvas) and not cur.cget("scrollregion"):
                            pass
                        else:
                            first, last = cur.yview()
                            if last - first < 0.9999:
                                cur.yview_scroll(scroll_units(cur), "units")
                                return "break"
                except tk.TclError:
                    pass
            if isinstance(cur, (tk.Tk, tk.Toplevel)):
                break
            cur = getattr(cur, "master", None)
        return None

    def _on_table_b1_press(self, event):
        self._drag_anchor = None
        self._drag_from_empty = False
        self._drag_active = False
        self._drag_ctrl = False
        self._drag_base_selection = ()
        region = self.table.identify_region(event.x, event.y)
        if region in ("heading", "separator"):
            return None
        if event.state & 0x0001:
            return None
        row_id = self.table.identify_row(event.y)
        self._drag_start_y = event.y
        self._drag_ctrl = bool(event.state & (0x0008 | 0x0004))
        self._drag_base_selection = tuple(self.table.selection()) if self._drag_ctrl else ()
        if region in ("cell", "tree") and row_id:
            self._drag_anchor = row_id
            return None
        # Clicked empty space inside the table body: clear selection (unless Ctrl held) and allow drag-select from here.
        self._drag_from_empty = True
        if not self._drag_ctrl and self.table.selection():
            self.table.selection_remove(*self.table.selection())
            self.table.focus("")
            self.render()
        return "break"

    def _rows_overlapping_band(self, y_lo, y_hi):
        overlapping = []
        for cid in self.table.get_children():
            box = self.table.bbox(cid)
            if not box:
                continue
            row_top = box[1]
            row_bottom = box[1] + box[3]
            if row_bottom >= y_lo and row_top <= y_hi:
                overlapping.append(cid)
        return overlapping

    def _on_table_b1_drag(self, event):
        if not self._drag_anchor and not self._drag_from_empty:
            return None
        children = self.table.get_children()
        if not children:
            return None

        if self._drag_from_empty:
            if abs(event.y - self._drag_start_y) < 4 and not self._drag_active:
                return "break"
            self._drag_active = True
            row_id = self.table.identify_row(event.y)
            y_lo = min(self._drag_start_y, event.y)
            y_hi = max(self._drag_start_y, event.y)
            overlapping = self._rows_overlapping_band(y_lo, y_hi)
            if self._drag_anchor is None:
                if overlapping:
                    self._drag_anchor = overlapping[-1] if event.y <= self._drag_start_y else overlapping[0]
                elif row_id:
                    self._drag_anchor = row_id
            if not row_id:
                height = self.table.winfo_height()
                if event.y < 28:
                    self.table.yview_scroll(-1, "units")
                    row_id = self.table.identify_row(30) or children[0]
                elif height > 0 and event.y >= height - 4 and self._drag_anchor is not None and event.y > self._drag_start_y:
                    self.table.yview_scroll(1, "units")
                    row_id = self.table.identify_row(max(30, height - 10)) or children[-1]
                elif not overlapping:
                    if tuple(self.table.selection()) != self._drag_base_selection:
                        self.table.selection_set(self._drag_base_selection)
                    return "break"
                else:
                    row_id = overlapping[0] if event.y <= self._drag_start_y else overlapping[-1]
            if not self._drag_anchor or self._drag_anchor not in children or not row_id or row_id not in children:
                return "break"
        else:
            if self._drag_anchor not in children:
                return None
            row_id = self.table.identify_row(event.y)
            if not row_id:
                height = self.table.winfo_height()
                if event.y < 28:
                    self.table.yview_scroll(-1, "units")
                    row_id = self.table.identify_row(30) or children[0]
                elif height > 0 and event.y >= height - 4:
                    self.table.yview_scroll(1, "units")
                    row_id = self.table.identify_row(max(30, height - 10)) or children[-1]
                else:
                    return "break" if self._drag_active else None
            if not self._drag_active:
                if row_id == self._drag_anchor and abs(event.y - self._drag_start_y) < 6:
                    return None
                self._drag_active = True

        anchor_idx = children.index(self._drag_anchor)
        target_idx = children.index(row_id)
        lo, hi = (anchor_idx, target_idx) if anchor_idx <= target_idx else (target_idx, anchor_idx)
        dragged = list(children[lo : hi + 1])
        if self._drag_ctrl:
            merged = list(self._drag_base_selection)
            seen = set(merged)
            for item in dragged:
                if item not in seen:
                    seen.add(item)
                    merged.append(item)
            new_selection = tuple(merged)
        else:
            new_selection = tuple(dragged)
        if tuple(self.table.selection()) != new_selection:
            self.table.selection_set(new_selection)
        self.table.focus(row_id)
        self.table.see(row_id)
        return "break"

    def _on_table_b1_release(self, event):
        self._drag_anchor = None
        self._drag_from_empty = False
        self._drag_active = False
        self._drag_ctrl = False
        self._drag_base_selection = ()
        return None

    def open_context_menu(self, event):
        row_id = self.table.identify_row(event.y)
        if not row_id:
            return
        if row_id not in self.table.selection():
            self.table.selection_set(row_id)
            self.table.focus(row_id)
            self.render()
        try:
            self.operation_popup.tk_popup(event.x_root, event.y_root)
        finally:
            self.operation_popup.grab_release()

    def select_all(self, event=None):
        self.table.selection_set(self.table.get_children())
        return "break"

    def make_table(self, parent, columns, widths, height, expand=False, tree_first_column=False):
        container = ttk.Frame(parent)
        container.pack(fill="both", expand=expand)
        if tree_first_column:
            table = ttk.Treeview(
                container,
                columns=columns,
                displaycolumns=columns[1:],
                show="tree headings",
                height=height,
                selectmode="browse",
                style="Fleet.Treeview",
            )
            table.heading("#0", text=columns[0], anchor="center")
            table.column("#0", width=widths[0], minwidth=130, anchor="w")
            for name, width in zip(columns[1:], widths[1:]):
                table.heading(name, text=name, anchor="center")
                table.column(name, width=width, minwidth=45, anchor="center")
        else:
            table = ttk.Treeview(container, columns=columns, show="headings", height=height, selectmode="browse")
            for name, width in zip(columns, widths):
                table.heading(name, text=name, anchor="center")
                table.column(name, width=width, minwidth=45, anchor="center")
        scroll = ttk.Scrollbar(container, command=table.yview)
        table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        horizontal = ttk.Scrollbar(container, orient="horizontal", command=table.xview)

        def _sync_hscroll(first, last):
            horizontal.set(first, last)
            if float(first) <= 0.0 and float(last) >= 1.0:
                if horizontal.winfo_manager():
                    horizontal.pack_forget()
            elif not horizontal.winfo_manager():
                horizontal.pack(side="bottom", fill="x", before=table)

        table.configure(xscrollcommand=_sync_hscroll)
        table.pack(fill="both", expand=True)
        table.tag_configure("busy", foreground="#c2410c", background="#fff7ed", font=(UI_FONT, 10, "bold"))
        if tree_first_column:
            table.tag_configure("error", foreground="#5b6b7d")
        else:
            table.tag_configure("error", foreground="#b91c1c", background="#fef2f2", font=(UI_FONT, 10, "bold"))
        table.tag_configure("ok", foreground="#147861")
        table.tag_configure("unknown", foreground="#5b6b7d")
        return table
