"use client"

import * as React from "react"
import { MoreHorizontal } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Gated } from "@/components/features/capabilities/gated"

interface DataTableRowActionsProps<TData> {
  row: TData
  actions?: {
    label: string
    onClick: (row: TData) => void
    variant?: "default" | "destructive"
    separator?: boolean
    /** Route the action calls, e.g. "DELETE /api/v1/x/{id}"; gates the item when set. */
    op?: string
    /** Disables the item, e.g. when the server does not offer its op. */
    disabled?: boolean
    /** The item's tooltip, e.g. the reason it is disabled. */
    title?: string
    /**
     * The server op the item calls ("METHOD /api/v1/path"). When set, the
     * item is gated on it: an op the server does not enable disables the
     * item with the reason as its title.
     */
    op?: string
  }[]
}

/** gateItem wraps item in the capability gate of op, when there is one. */
function gateItem(op: string | undefined, item: React.ReactElement<{ disabled?: boolean; title?: string }>) {
  return op ? <Gated op={op}>{item}</Gated> : item
}

/**
 * Row actions dropdown component for DataTable
 *
 * Features:
 * - Three-dot menu for row-specific actions
 * - Support for destructive actions (e.g., Delete)
 * - Separators between action groups
 * - Accessible with keyboard navigation
 *
 * Usage in column definition:
 * {
 *   id: "actions",
 *   cell: ({ row }) => (
 *     <DataTableRowActions
 *       row={row.original}
 *       actions={[
 *         { label: "View", onClick: (row) => viewRow(row) },
 *         { label: "Edit", onClick: (row) => editRow(row) },
 *         { label: "Delete", onClick: (row) => deleteRow(row), variant: "destructive", separator: true },
 *       ]}
 *     />
 *   ),
 * }
 */
export function DataTableRowActions<TData>({
  row,
  actions = [],
}: DataTableRowActionsProps<TData>) {
  if (actions.length === 0) {
    return null
  }

  // Wrap the menu in a div that swallows the bubbling click before it
  // reaches the parent row. The wrapper does not interfere with Radix
  // pointer-down handlers on the trigger itself, so the menu still
  // opens, but a parent <tr onClick> won't fire and navigate away.
  return (
    <div
      onClick={(e) => e.stopPropagation()}
      onPointerDown={(e) => e.stopPropagation()}
    >
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="ghost"
            className="flex h-8 w-8 p-0 data-[state=open]:bg-muted"
          >
            <MoreHorizontal className="h-4 w-4" />
            <span className="sr-only">Open menu</span>
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-[160px]">
          {actions.map((action, index) => (
            <React.Fragment key={index}>
              {action.separator && <DropdownMenuSeparator />}
              {gateItem(
                action.op,
                <DropdownMenuItem
                  // onSelect, not onClick: Radix withholds it from a disabled
                  // item, where a bare onClick still fires on a click.
                  onSelect={() => action.onClick(row)}
                  disabled={action.disabled}
                  title={action.title}
                  className={
                    action.variant === "destructive"
                      ? "text-destructive focus:text-destructive"
                      : ""
                  }
                >
                  {action.label}
                </DropdownMenuItem>
              )}
            </React.Fragment>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  )
}
