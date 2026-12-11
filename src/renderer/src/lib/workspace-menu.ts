import { nextTick, ref, type Ref } from 'vue'

export function useWorkspaceMenu(menu: Ref<HTMLElement | null>): {
  target: Ref<string | null>
  show: (event: MouseEvent | KeyboardEvent, id: string) => Promise<void>
  close: () => void
  onKeydown: (event: KeyboardEvent) => void
} {
  const target = ref<string | null>(null)
  let invoker: HTMLElement | null = null

  async function show(event: MouseEvent | KeyboardEvent, id: string): Promise<void> {
    const source = event.currentTarget
    if (!(source instanceof HTMLElement)) return
    event.preventDefault()
    const rect = source.getBoundingClientRect()
    const x = event instanceof MouseEvent && event.clientX ? event.clientX : rect.left
    const y = event instanceof MouseEvent && event.clientY ? event.clientY : rect.bottom
    invoker = source.matches('button') ? source : source.querySelector('button')
    target.value = id
    await nextTick()
    const element = menu.value
    if (!element || target.value !== id) return
    if (!element.matches(':popover-open')) element.showPopover()
    element.style.left = `${Math.max(4, Math.min(x, window.innerWidth - element.offsetWidth - 4))}px`
    element.style.top = `${Math.max(4, Math.min(y, window.innerHeight - element.offsetHeight - 4))}px`
    element.querySelector<HTMLElement>('button:not(:disabled)')?.focus()
  }

  function close(): void {
    menu.value?.hidePopover()
    invoker?.focus()
  }

  function onKeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape') {
      event.preventDefault()
      event.stopPropagation()
      close()
      return
    }
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return
    event.preventDefault()
    const options = Array.from(
      menu.value?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)') ?? []
    )
    if (!options.length) return
    const index = options.findIndex((option) => option === document.activeElement)
    const last = options.length - 1
    let next = event.key === 'ArrowDown' ? (index + 1) % options.length : index - 1
    if (event.key === 'Home') next = 0
    if (event.key === 'End' || next < 0) next = last
    options[next]?.focus()
  }

  return { target, show, close, onKeydown }
}

export function opensWorkspaceMenu(event: KeyboardEvent): boolean {
  return event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')
}
